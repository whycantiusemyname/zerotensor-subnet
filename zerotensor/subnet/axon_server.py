"""
ZeroTensor Cross-Process HTTP Axon Server & Dendrite HTTP Client.

Provides real network-layer Miner <-> Validator and Gateway <-> Miner transport over HTTP/JSON:
- `create_miner_app(miner, epoch_store)`: FastAPI HTTP Axon service exposing:
  - `GET  /health`          : Liveness, hotkey, mode, and cached epoch metadata.
  - `POST /zt/v1/epoch/prove`: Deterministically derive epoch tasks from beacon, generate hotkey-bound
                               ZK-ML proofs, cache the batch in `epoch_store`, and return the
                               compact `zt1|...` commitment payload.
  - `POST /zt/v1/reveal`    : Validator reveal endpoint returning requested `ZKMLProof` JSON payloads.
  - `POST /zt/v1/prove`     : Live organic inference proving endpoint for the Enterprise Gateway.
- `DendriteHTTPClient`: `httpx`-backed Validator/Gateway client with strict timeouts, concurrent
  multi-miner reveal fetching, and pre-parse per-task & response-level byte-cap DoS guards.
"""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Mapping, Sequence

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from zerotensor.config import MAX_PROOF_BYTES, MAX_TASKS_PER_EPOCH
from zerotensor.ml.models import get_model
from zerotensor.ml.prover import (
    ProofContext,
    ZKMLProof,
    commit_private_input,
    prove_inference,
)
from zerotensor.protocol.drand import EpochBeacon, generate_epoch_tasks
from zerotensor.subnet.miner import MinerEpochArtifacts, ZeroTensorMiner

MAX_PRIVATE_FEATURE_ABS: int = 32_767


class EpochProveRequest(BaseModel):
    epoch: int = Field(..., ge=0)
    open_block: int = Field(..., ge=0)
    commit_cutoff_block: int = Field(..., ge=0)
    drand_round: int = Field(default=0, ge=0)
    randomness_hex: str = Field(..., min_length=16)
    source: str = Field(default="drand-quicknet")
    task_count: int = Field(default=4, ge=1, le=MAX_TASKS_PER_EPOCH)
    model_ids: list[str] | None = None
    max_tasks: int | None = Field(default=None, ge=1, le=MAX_TASKS_PER_EPOCH)
    commit_block: int | None = Field(default=None, ge=0)
    time_budget_s: float | None = Field(default=None, gt=0.0)


class RevealRequest(BaseModel):
    netuid: int | None = None
    epoch: int = Field(..., ge=0)
    task_ids: list[str] | None = None
    expected_batch_root: str | None = None


class SingleProveRequest(BaseModel):
    netuid: int = Field(default=1, ge=0)
    epoch: int = Field(default=1, ge=0)
    drand_beacon: str = Field(default="0" * 64)
    task_id: str = Field(..., min_length=1)
    model_id: str = Field(default="credit-risk-v1")
    private_input: list[int]
    c_x_hex: list[str] | None = None
    x_blindings_hex: list[str] | None = None
    mode: str | None = None


def create_miner_app(
    miner: ZeroTensorMiner,
    epoch_store: dict[int, MinerEpochArtifacts] | None = None,
    *,
    proof_hook: Callable[[MinerEpochArtifacts], MinerEpochArtifacts] | None = None,
) -> FastAPI:
    """
    Create a FastAPI HTTP Axon server wrapping a `ZeroTensorMiner` instance.

    Parameters
    ----------
    miner:
        Configured `ZeroTensorMiner` bound to a specific `netuid` and `hotkey_ss58`.
    epoch_store:
        Optional shared dict mapping `epoch -> MinerEpochArtifacts`. When omitted,
        defaults to `miner._epoch_cache`.
    proof_hook:
        Optional server-side transform applied after `prove_epoch_tasks` (used by
        red-team / adversarial miner harnesses to simulate proof-copiers or forgers
        without exposing untrusted client override parameters on HTTP).
    """
    store: dict[int, MinerEpochArtifacts] = (
        epoch_store if epoch_store is not None else miner._epoch_cache
    )
    store_lock = threading.Lock()

    app = FastAPI(
        title="ZeroTensor Miner HTTP Axon",
        version="0.1.0",
        description="Cross-process HTTP Axon serving hotkey-bound ZK-ML proofs for ZeroTensor.",
    )
    app.state.miner = miner
    app.state.epoch_store = store

    @app.get("/health")
    def health() -> dict[str, Any]:
        with store_lock:
            cached_epochs = sorted(store.keys())
        return {
            "status": "ok",
            "service": "zerotensor-miner-axon",
            "netuid": miner.netuid,
            "hotkey": miner.hotkey_ss58,
            "mode": miner.mode,
            "cached_epochs": cached_epochs,
        }

    @app.post("/zt/v1/epoch/prove")
    def epoch_prove(req: EpochProveRequest) -> dict[str, Any]:
        beacon = EpochBeacon(
            epoch=req.epoch,
            open_block=req.open_block,
            commit_cutoff_block=req.commit_cutoff_block,
            drand_round=req.drand_round,
            randomness_hex=req.randomness_hex,
            source=req.source,
        )
        tasks = generate_epoch_tasks(
            netuid=miner.netuid,
            beacon=beacon,
            count=req.task_count,
            model_ids=req.model_ids,
        )
        artifacts = miner.prove_epoch_tasks(
            beacon=beacon,
            tasks=tasks,
            max_tasks=req.max_tasks,
            commit_block=req.commit_block,
            time_budget_s=req.time_budget_s,
        )
        if proof_hook is not None:
            artifacts = proof_hook(artifacts)

        with store_lock:
            store[beacon.epoch] = artifacts
            miner._epoch_cache[beacon.epoch] = artifacts

        return {
            "netuid": miner.netuid,
            "epoch": artifacts.epoch,
            "miner_hotkey": miner.hotkey_ss58,
            "mode": miner.mode,
            "commitment": artifacts.commitment_str,
            "batch_root": artifacts.commitment.batch_root,
            "task_count": artifacts.commitment.task_count,
            "total_proof_bytes": artifacts.commitment.total_proof_bytes,
            "commit_block": artifacts.commitment.commit_block,
            "task_ids": sorted(artifacts.proofs.keys()),
            "elapsed_ms": round(artifacts.elapsed_ms, 2),
        }

    @app.post("/zt/v1/reveal")
    def reveal(req: RevealRequest) -> dict[str, Any]:
        with store_lock:
            artifacts = store.get(req.epoch) or miner._epoch_cache.get(req.epoch)

        if artifacts is None:
            return {
                "netuid": miner.netuid,
                "epoch": req.epoch,
                "miner_hotkey": miner.hotkey_ss58,
                "batch_root": "",
                "commitment": None,
                "revealed_proofs": {},
            }

        if req.task_ids is not None:
            wanted = set(req.task_ids)
            selected = {
                tid: prf.to_dict()
                for tid, prf in artifacts.proofs.items()
                if tid in wanted
            }
        else:
            selected = {tid: prf.to_dict() for tid, prf in artifacts.proofs.items()}

        return {
            "netuid": miner.netuid,
            "epoch": req.epoch,
            "miner_hotkey": miner.hotkey_ss58,
            "batch_root": artifacts.commitment.batch_root,
            "commitment": artifacts.commitment_str,
            "revealed_proofs": selected,
        }

    @app.post("/zt/v1/prove")
    def prove_single(req: SingleProveRequest) -> dict[str, Any]:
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

        if req.c_x_hex is not None and req.x_blindings_hex is not None:
            if len(req.c_x_hex) != model.input_dim or len(req.x_blindings_hex) != model.input_dim:
                raise HTTPException(
                    status_code=400,
                    detail="c_x_hex and x_blindings_hex must match model input_dim",
                )
            c_x_hex = list(req.c_x_hex)
            try:
                x_blindings = [int(h, 16) for h in req.x_blindings_hex]
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid hex blinding: {exc}") from exc
        else:
            c_x_hex, x_blindings = commit_private_input(req.private_input)

        prove_mode = req.mode if req.mode in ("baseline", "optimized") else miner.mode
        ctx = ProofContext(
            netuid=req.netuid,
            epoch=req.epoch,
            drand_beacon=req.drand_beacon,
            task_id=req.task_id,
            miner_hotkey=miner.hotkey_ss58,
            model_id=model.model_id,
        )
        t0 = time.perf_counter()
        proof = prove_inference(
            model=model,
            x_signed=req.private_input,
            ctx=ctx,
            x_commitments_hex=c_x_hex,
            x_blindings=x_blindings,
            mode=prove_mode,
        )
        prove_ms = (time.perf_counter() - t0) * 1000.0
        proof_bytes = len(proof.to_bytes())
        return {
            "task_id": req.task_id,
            "model_id": model.model_id,
            "miner_hotkey": miner.hotkey_ss58,
            "mode": prove_mode,
            "prove_ms": round(prove_ms, 2),
            "proof_bytes": proof_bytes,
            "c_x_hex": c_x_hex,
            "proof": proof.to_dict(),
        }

    return app


class DendriteHTTPClient:
    """
    Real HTTP Dendrite client used by Validators and the Enterprise Gateway to query
    remote Miner HTTP Axons with strict timeouts and anti-DoS byte caps.
    """

    def __init__(
        self,
        *,
        timeout_s: float = 15.0,
        max_proof_bytes: int = MAX_PROOF_BYTES,
        max_tasks_per_epoch: int = MAX_TASKS_PER_EPOCH,
    ) -> None:
        self.timeout_s = float(timeout_s)
        self.max_proof_bytes = int(max_proof_bytes)
        self.max_tasks_per_epoch = int(max_tasks_per_epoch)
        self.max_reveal_response_bytes = (
            self.max_tasks_per_epoch * self.max_proof_bytes + 65_536
        )

    @staticmethod
    def _base(miner_url: str) -> str:
        return miner_url.strip().rstrip("/")

    def health(self, miner_url: str) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout_s) as client:
            resp = client.get(f"{self._base(miner_url)}/health")
            resp.raise_for_status()
            return dict(resp.json())

    def request_epoch_prove(
        self,
        miner_url: str,
        beacon: EpochBeacon,
        *,
        task_count: int = 4,
        model_ids: Sequence[str] | None = None,
        max_tasks: int | None = None,
        commit_block: int | None = None,
        time_budget_s: float | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "epoch": beacon.epoch,
            "open_block": beacon.open_block,
            "commit_cutoff_block": beacon.commit_cutoff_block,
            "drand_round": beacon.drand_round,
            "randomness_hex": beacon.randomness_hex,
            "source": beacon.source,
            "task_count": task_count,
        }
        if model_ids is not None:
            payload["model_ids"] = list(model_ids)
        if max_tasks is not None:
            payload["max_tasks"] = max_tasks
        if commit_block is not None:
            payload["commit_block"] = commit_block
        if time_budget_s is not None:
            payload["time_budget_s"] = time_budget_s

        with httpx.Client(timeout=self.timeout_s) as client:
            resp = client.post(f"{self._base(miner_url)}/zt/v1/epoch/prove", json=payload)
            resp.raise_for_status()
            return dict(resp.json())

    def reveal_epoch_proofs(
        self,
        miner_url: str,
        *,
        netuid: int,
        epoch: int,
        task_ids: Sequence[str] | None = None,
        expected_batch_root: str | None = None,
    ) -> tuple[dict[str, ZKMLProof], list[str]]:
        """
        Pull revealed proofs from a miner HTTP Axon (`POST /zt/v1/reveal`).
        Enforces strict response-size and per-task byte caps BEFORE deserializing proofs.
        """
        payload: dict[str, Any] = {
            "netuid": netuid,
            "epoch": epoch,
        }
        if task_ids is not None:
            payload["task_ids"] = list(task_ids)
        if expected_batch_root is not None:
            payload["expected_batch_root"] = expected_batch_root

        errors: list[str] = []
        proofs: dict[str, ZKMLProof] = {}

        try:
            with httpx.Client(timeout=self.timeout_s) as client:
                with client.stream(
                    "POST", f"{self._base(miner_url)}/zt/v1/reveal", json=payload
                ) as resp:
                    if resp.status_code != 200:
                        return {}, [f"http_status_{resp.status_code}"]
                    chunks: list[bytes] = []
                    total_read = 0
                    for chunk in resp.iter_bytes():
                        total_read += len(chunk)
                        if total_read > self.max_reveal_response_bytes:
                            return {}, [
                                f"reveal_response_exceeds_cap:{total_read}>{self.max_reveal_response_bytes}"
                            ]
                        chunks.append(chunk)
                    raw_body = b"".join(chunks)
        except Exception as exc:
            return {}, [f"http_error:{type(exc).__name__}:{exc}"]

        try:
            body = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            return {}, [f"invalid_json:{exc}"]

        raw_map = body.get("revealed_proofs")
        if not isinstance(raw_map, dict):
            return {}, ["missing_revealed_proofs_map"]

        allowed_tasks = set(task_ids) if task_ids is not None else None
        if len(raw_map) > self.max_tasks_per_epoch:
            errors.append(
                f"too_many_revealed_tasks:{len(raw_map)}>{self.max_tasks_per_epoch}"
            )

        for idx, (tid, raw_proof) in enumerate(raw_map.items()):
            if idx >= self.max_tasks_per_epoch:
                break
            if allowed_tasks is not None and tid not in allowed_tasks:
                continue

            if isinstance(raw_proof, str):
                raw_bytes = raw_proof.encode("utf-8")
                if len(raw_bytes) > self.max_proof_bytes:
                    errors.append(
                        f"{tid}:proof_exceeds_max_bytes({len(raw_bytes)}>{self.max_proof_bytes})"
                    )
                    continue
                try:
                    proofs[tid] = ZKMLProof.from_bytes(raw_bytes)
                except Exception as exc:
                    errors.append(f"{tid}:malformed_proof:{exc}")
            elif isinstance(raw_proof, dict):
                raw_bytes = json.dumps(raw_proof, separators=(",", ":")).encode("utf-8")
                if len(raw_bytes) > self.max_proof_bytes:
                    errors.append(
                        f"{tid}:proof_exceeds_max_bytes({len(raw_bytes)}>{self.max_proof_bytes})"
                    )
                    continue
                try:
                    proofs[tid] = ZKMLProof.from_dict(raw_proof)
                except Exception as exc:
                    errors.append(f"{tid}:malformed_proof:{exc}")
            else:
                errors.append(f"{tid}:unsupported_proof_type")

        return proofs, errors

    def reveal_many(
        self,
        miner_endpoints: Mapping[int, str],
        *,
        netuid: int,
        epoch: int,
        task_ids: Sequence[str] | None = None,
        expected_roots: Mapping[int, str] | None = None,
        concurrent: bool = True,
        max_workers: int = 8,
    ) -> dict[int, tuple[dict[str, ZKMLProof], list[str]]]:
        """Fetch revealed proofs from multiple miner HTTP Axons (concurrently or sequentially)."""
        if not miner_endpoints:
            return {}

        def _fetch_one(uid: int, url: str) -> tuple[int, tuple[dict[str, ZKMLProof], list[str]]]:
            root = expected_roots.get(uid) if expected_roots is not None else None
            return uid, self.reveal_epoch_proofs(
                url,
                netuid=netuid,
                epoch=epoch,
                task_ids=task_ids,
                expected_batch_root=root,
            )

        results: dict[int, tuple[dict[str, ZKMLProof], list[str]]] = {}
        if concurrent and len(miner_endpoints) > 1:
            workers = min(max(1, max_workers), len(miner_endpoints))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [
                    pool.submit(_fetch_one, uid, url)
                    for uid, url in miner_endpoints.items()
                ]
                for fut in as_completed(futs):
                    uid, res = fut.result()
                    results[uid] = res
        else:
            for uid, url in miner_endpoints.items():
                _, res = _fetch_one(uid, url)
                results[uid] = res
        return results

    def prove_single(
        self,
        miner_url: str,
        *,
        netuid: int,
        epoch: int,
        drand_beacon: str,
        task_id: str,
        model_id: str,
        private_input: Sequence[int],
        c_x_hex: Sequence[str] | None = None,
        x_blindings: Sequence[int] | None = None,
        mode: str | None = None,
    ) -> dict[str, Any]:
        """Route a single inference proving request to a remote Miner HTTP Axon (`POST /zt/v1/prove`)."""
        payload: dict[str, Any] = {
            "netuid": netuid,
            "epoch": epoch,
            "drand_beacon": drand_beacon,
            "task_id": task_id,
            "model_id": model_id,
            "private_input": [int(v) for v in private_input],
        }
        if c_x_hex is not None and x_blindings is not None:
            payload["c_x_hex"] = list(c_x_hex)
            payload["x_blindings_hex"] = [hex(int(r)) for r in x_blindings]
        if mode is not None:
            payload["mode"] = mode

        max_resp = self.max_proof_bytes + 32_768
        with httpx.Client(timeout=self.timeout_s) as client:
            with client.stream(
                "POST", f"{self._base(miner_url)}/zt/v1/prove", json=payload
            ) as resp:
                resp.raise_for_status()
                chunks: list[bytes] = []
                total_read = 0
                for chunk in resp.iter_bytes():
                    total_read += len(chunk)
                    if total_read > max_resp:
                        raise ValueError(
                            f"Remote miner proof response exceeds cap ({total_read} > {max_resp})"
                        )
                    chunks.append(chunk)
                body = json.loads(b"".join(chunks).decode("utf-8"))

        proof_dict = body.get("proof")
        if not isinstance(proof_dict, dict):
            raise ValueError("Remote miner axon response missing 'proof' object")
        proof_raw = json.dumps(proof_dict, separators=(",", ":")).encode("utf-8")
        if len(proof_raw) > self.max_proof_bytes:
            raise ValueError(
                f"Remote miner proof exceeds MAX_PROOF_BYTES ({len(proof_raw)} > {self.max_proof_bytes})"
            )
        return dict(body)
