"""
Drand Quicknet Randomness Beacon & Deterministic Epoch Task Stream Generator.

Prevents precomputation and lookup-table attacks:
- Every epoch opens at block B_open with an unpredictable Drand Quicknet beacon
  (or block-hash-pinned fallback on localnet/offline CI).
- From `(netuid, epoch, drand_beacon)`, all miners and validators deterministically
  derive the exact ordered stream of private-inference proving tasks T_0, T_1, ..., T_{K-1},
  including their model architecture, private input vector x (known to prover/task issuer),
  and public Pedersen input commitment C_x (shared with validators).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping, Sequence

import httpx

from zerotensor.config import (
    DRAND_QUICKNET_BASE_URL,
    DRAND_QUICKNET_GENESIS,
    DRAND_QUICKNET_PERIOD,
    MAX_TASKS_PER_EPOCH,
)
from zerotensor.crypto.field import N
from zerotensor.crypto.pedersen import Pedersen
from zerotensor.ml.models import MODEL_REGISTRY, QuantizedMLP, get_model

ORDERED_MODEL_IDS: tuple[str, ...] = (
    "credit-risk-v1",
    "clinical-triage-v1",
    "agent-guard-v1",
)


@dataclass(frozen=True)
class EpochBeacon:
    epoch: int
    open_block: int
    commit_cutoff_block: int
    drand_round: int
    randomness_hex: str
    source: str  # "drand-quicknet" | "subtensor-block-hash"


@dataclass(frozen=True)
class InferenceTask:
    """Single deterministic epoch proving task derived from the epoch beacon."""

    task_index: int
    task_id: str
    epoch: int
    model_id: str
    model_root: str
    complexity_weight: float
    # Deterministic benchmark witness (for canonical public epoch challenges)
    x_signed: tuple[int, ...]
    x_blindings: tuple[int, ...]
    c_x_hex: tuple[str, ...]


def compute_drand_round_for_timestamp(block_timestamp_s: int) -> int:
    """Deterministically map a finalized Subtensor block Unix timestamp to a unique Drand Quicknet round."""
    if block_timestamp_s <= DRAND_QUICKNET_GENESIS:
        return 1
    return (block_timestamp_s - DRAND_QUICKNET_GENESIS) // DRAND_QUICKNET_PERIOD + 1


def fetch_drand_beacon(
    epoch: int,
    open_block: int,
    commit_window_blocks: int,
    *,
    open_block_timestamp_s: int,
    block_hash_hex: str,
    timeout_s: float = 3.0,
) -> EpochBeacon:
    """
    Fetch the exact Drand Quicknet round pinned to `open_block_timestamp_s` (NEVER `/public/latest`!),
    verify `sha256(signature) == randomness`, and mix with `block_hash_hex` via BLAKE2b-256 so all
    honest validators derive the exact same epoch beacon regardless of wall-clock fetch timing.
    """
    target_round = compute_drand_round_for_timestamp(open_block_timestamp_s)
    url = f"{DRAND_QUICKNET_BASE_URL}/{target_round}"
    resp = httpx.get(url, timeout=timeout_s)
    resp.raise_for_status()
    data = resp.json()
    sig_hex = str(data["signature"])
    rand_hex = str(data["randomness"])
    if hashlib.sha256(bytes.fromhex(sig_hex)).hexdigest() != rand_hex:
        raise ValueError("Drand beacon randomness does not match sha256(signature)")
    combined_seed = hashlib.blake2b(
        f"ZeroTensor::DrandBeacon::ep={epoch}:blk={open_block}:rnd={target_round}:rand={rand_hex}:hash={block_hash_hex}".encode("utf-8"),
        digest_size=32,
    ).hexdigest()
    return EpochBeacon(
        epoch=epoch,
        open_block=open_block,
        commit_cutoff_block=open_block + commit_window_blocks,
        drand_round=int(data["round"]),
        randomness_hex=combined_seed,
        source="drand-quicknet",
    )


def derive_local_beacon(
    epoch: int,
    open_block: int,
    commit_window_blocks: int,
    block_hash_hex: str,
) -> EpochBeacon:
    """Deterministic block-hash-pinned beacon for localnet / offline reproducible audits."""
    digest = hashlib.blake2b(
        f"ZeroTensor::LocalBeacon::ep={epoch}:blk={open_block}:hash={block_hash_hex}".encode("utf-8"),
        digest_size=32,
    ).hexdigest()
    return EpochBeacon(
        epoch=epoch,
        open_block=open_block,
        commit_cutoff_block=open_block + commit_window_blocks,
        drand_round=open_block,
        randomness_hex=digest,
        source="subtensor-block-hash",
    )


def _derive_task_input_and_blindings(
    seed_bytes: bytes, dim: int
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[str, ...]]:
    """Derive deterministic signed INT8 inputs and Pedersen commitments for canonical epoch challenges."""
    x_vals: list[int] = []
    blindings: list[int] = []
    c_x: list[str] = []
    for i in range(dim):
        hx = hashlib.blake2b(seed_bytes + b":x:" + i.to_bytes(4, "big"), digest_size=32).digest()
        hr = hashlib.blake2b(seed_bytes + b":r:" + i.to_bytes(4, "big"), digest_size=32).digest()
        # Signed INT8 in [-32, 32] (realistic quantized normalized features)
        xv = (int.from_bytes(hx[:2], "big") % 65) - 32
        rv = (int.from_bytes(hr, "big") % (N - 1)) + 1
        x_vals.append(xv)
        blindings.append(rv)
        c_x.append(Pedersen.commit(xv % N, rv).to_hex())
    return tuple(x_vals), tuple(blindings), tuple(c_x)


def generate_epoch_tasks(
    netuid: int,
    beacon: EpochBeacon,
    count: int = 8,
    model_ids: Sequence[str] | None = None,
    pinned_model_roots: Mapping[str, str] | None = None,
) -> list[InferenceTask]:
    """
    Deterministically generate `count` ordered proving tasks for `beacon`.
    Rotates across model families each epoch (non-stationary workload mix against stale weight-copying).
    """
    n_tasks = min(max(1, count), MAX_TASKS_PER_EPOCH)
    pool = tuple(model_ids) if model_ids is not None else ORDERED_MODEL_IDS
    tasks: list[InferenceTask] = []

    for idx in range(n_tasks):
        seed_str = f"zt1:task:{netuid}:{beacon.epoch}:{beacon.randomness_hex}:{idx}"
        seed_bytes = hashlib.blake2b(seed_str.encode("utf-8"), digest_size=32).digest()
        # Deterministic balanced cyclic rotation across model families (eliminates random complexity variance!)
        model_idx = (beacon.epoch + idx) % len(pool)
        mid = pool[model_idx]
        pinned_root = pinned_model_roots.get(mid) if pinned_model_roots else None
        model: QuantizedMLP = get_model(mid, model_root=pinned_root)
        task_id = f"ep{beacon.epoch}-t{idx:02d}-{seed_bytes.hex()[:10]}"
        x_signed, x_blindings, c_x_hex = _derive_task_input_and_blindings(
            seed_bytes, model.input_dim
        )
        tasks.append(
            InferenceTask(
                task_index=idx,
                task_id=task_id,
                epoch=beacon.epoch,
                model_id=model.model_id,
                model_root=model.model_root,
                complexity_weight=model.complexity_weight,
                x_signed=x_signed,
                x_blindings=x_blindings,
                c_x_hex=c_x_hex,
            )
        )
    return tasks
