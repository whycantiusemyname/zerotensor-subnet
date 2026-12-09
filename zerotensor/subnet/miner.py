"""
ZeroTensor Bittensor Subnet Miner.

Operates in two genuine competitive modes:
- `baseline`: pure-Python sequential reference ZK-ML prover
- `optimized`: parallel multi-threaded libsecp256k1 + batched task prover

Supports:
1. On-chain epoch participation: syncs Drand/block beacon, generates hotkey-bound ZK-ML proofs
   for as many tasks as possible before `commit_cutoff_block`, publishes compact on-chain
   commitment via `subtensor.commit()`, and serves revealed proofs over Bittensor Axon.
2. Live organic gateway queries via `ZKMLTaskSynapse`.
"""

from __future__ import annotations

import logging
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Sequence

from zerotensor.config import PROTOCOL_VERSION
from zerotensor.ml.models import get_model
from zerotensor.ml.prover import ProofContext, ZKMLProof, prove_inference
from zerotensor.protocol.commitment import BatchCommitment, compute_batch_root, encode_commitment
from zerotensor.protocol.drand import EpochBeacon, InferenceTask, generate_epoch_tasks
from zerotensor.protocol.synapse import ProofRevealSynapse, ZKMLTaskSynapse

logger = logging.getLogger("zerotensor.miner")


def _prove_task_worker(
    args: tuple[int, int, str, str, InferenceTask],
) -> tuple[str, ZKMLProof]:
    """Top-level picklable worker for true multi-core GIL-free ZK-ML batch proving."""
    netuid, epoch, drand_hex, hotkey_ss58, task = args
    model = get_model(task.model_id)
    ctx = ProofContext(
        netuid=netuid,
        epoch=epoch,
        drand_beacon=drand_hex,
        task_id=task.task_id,
        miner_hotkey=hotkey_ss58,
        model_id=task.model_id,
    )
    proof = prove_inference(
        model=model,
        x_signed=task.x_signed,
        ctx=ctx,
        x_commitments_hex=task.c_x_hex,
        x_blindings=task.x_blindings,
        mode="baseline",  # single-thread inside each worker process -> zero contention
    )
    return task.task_id, proof


@dataclass
class MinerEpochArtifacts:
    epoch: int
    commitment: BatchCommitment
    commitment_str: str
    proofs: dict[str, ZKMLProof]
    elapsed_ms: float


class ZeroTensorMiner:
    """Bittensor Miner node for ZeroTensor ZK-ML proving."""

    def __init__(
        self,
        *,
        netuid: int,
        hotkey_ss58: str,
        mode: str = "optimized",
        max_workers: int = 4,
        wallet: object | None = None,
        subtensor: object | None = None,
    ) -> None:
        self.netuid = netuid
        self.hotkey_ss58 = hotkey_ss58
        self.mode = mode
        self.max_workers = max(1, max_workers) if mode == "optimized" else 1
        self.wallet = wallet
        self.subtensor = subtensor
        self._epoch_cache: dict[int, MinerEpochArtifacts] = {}

    def prove_epoch_tasks(
        self,
        beacon: EpochBeacon,
        tasks: Sequence[InferenceTask],
        *,
        max_tasks: int | None = None,
        commit_block: int | None = None,
        time_budget_s: float | None = None,
    ) -> MinerEpochArtifacts:
        """
        Prove a batch of epoch tasks bound to `self.hotkey_ss58`, compute the compact
        on-chain BatchCommitment, and cache proofs for reveal.
        """
        t0 = time.perf_counter()
        target_tasks = list(tasks[:max_tasks]) if max_tasks is not None else list(tasks)
        proofs: dict[str, ZKMLProof] = {}

        def _prove_one(task: InferenceTask) -> tuple[str, ZKMLProof]:
            model = get_model(task.model_id)
            ctx = ProofContext(
                netuid=self.netuid,
                epoch=beacon.epoch,
                drand_beacon=beacon.randomness_hex,
                task_id=task.task_id,
                miner_hotkey=self.hotkey_ss58,
                model_id=task.model_id,
            )
            proof = prove_inference(
                model=model,
                x_signed=task.x_signed,
                ctx=ctx,
                x_commitments_hex=task.c_x_hex,
                x_blindings=task.x_blindings,
                mode=self.mode,
            )
            return task.task_id, proof

        if self.mode == "optimized" and self.max_workers > 1 and len(target_tasks) >= 4:
            work_items = [
                (self.netuid, beacon.epoch, beacon.randomness_hex, self.hotkey_ss58, t)
                for t in target_tasks
            ]
            pool = ProcessPoolExecutor(max_workers=min(self.max_workers, len(work_items)))
            try:
                futs = [pool.submit(_prove_task_worker, item) for item in work_items]
                for fut in as_completed(futs):
                    tid, prf = fut.result()
                    proofs[tid] = prf
                    if time_budget_s is not None and (time.perf_counter() - t0) > time_budget_s:
                        break
            finally:
                pool.shutdown(wait=(time_budget_s is None), cancel_futures=True)
        else:
            for t in target_tasks:
                if time_budget_s is not None and (time.perf_counter() - t0) > time_budget_s:
                    break
                tid, prf = _prove_one(t)
                proofs[tid] = prf

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        digests = [(tid, p.digest_hex()) for tid, p in proofs.items()]
        total_bytes = sum(len(p.to_bytes()) for p in proofs.values())
        batch_root = compute_batch_root(
            netuid=self.netuid,
            epoch=beacon.epoch,
            miner_hotkey=self.hotkey_ss58,
            task_proof_digests=digests,
        )
        c_block = commit_block if commit_block is not None else beacon.open_block + 1
        commitment = BatchCommitment(
            version=PROTOCOL_VERSION,
            epoch=beacon.epoch,
            task_count=len(proofs),
            total_proof_bytes=total_bytes,
            batch_root=batch_root,
            commit_block=c_block,
            miner_hotkey=self.hotkey_ss58,
        )
        commitment_str = encode_commitment(commitment)
        artifacts = MinerEpochArtifacts(
            epoch=beacon.epoch,
            commitment=commitment,
            commitment_str=commitment_str,
            proofs=proofs,
            elapsed_ms=elapsed_ms,
        )
        self._epoch_cache[beacon.epoch] = artifacts
        return artifacts

    def commit_on_chain(self, commitment_str: str, *, channel: int = 0) -> object:
        """Publish compact commitment string to Subtensor via native v11 `set_channel_commitment`."""
        if self.subtensor is None or self.wallet is None:
            raise RuntimeError("Subtensor and wallet must be attached for on-chain commit")
        if hasattr(self.subtensor, "execute_tool"):
            return self.subtensor.execute_tool(
                "set_channel_commitment",
                {
                    "netuid": self.netuid,
                    "mechid": 0,
                    "channel": channel,
                    "data": commitment_str,
                    "encoding": "utf8",
                },
                self.wallet,
            )
        if hasattr(self.subtensor, "set_commitment"):
            return self.subtensor.set_commitment(
                wallet=self.wallet,
                netuid=self.netuid,
                data=commitment_str,
            )
        return self.subtensor.commit(
            wallet=self.wallet,
            netuid=self.netuid,
            data=commitment_str,
        )

    def handle_reveal_synapse(self, synapse: ProofRevealSynapse) -> ProofRevealSynapse:
        """Axon handler: return revealed JSON proofs for a requested epoch."""
        art = self._epoch_cache.get(synapse.epoch)
        if art is None:
            synapse.revealed_proofs = {}
            return synapse
        synapse.revealed_proofs = {
            tid: prf.to_bytes().decode("utf-8") for tid, prf in art.proofs.items()
        }
        return synapse

    def handle_live_task_synapse(self, synapse: ZKMLTaskSynapse) -> ZKMLTaskSynapse:
        """Axon handler: generate a live hotkey-bound ZK-ML proof for organic gateway demand."""
        t0 = time.perf_counter()
        model = get_model(synapse.model_id)
        ctx = ProofContext(
            netuid=synapse.netuid,
            epoch=synapse.epoch,
            drand_beacon=synapse.drand_beacon,
            task_id=synapse.task_id,
            miner_hotkey=self.hotkey_ss58,
            model_id=synapse.model_id,
        )
        blindings = [int(h, 16) for h in synapse.x_blindings_hex] if synapse.x_blindings_hex else None
        c_x = synapse.c_x_hex if synapse.c_x_hex else None
        proof = prove_inference(
            model=model,
            x_signed=synapse.x_signed,
            ctx=ctx,
            x_commitments_hex=c_x,
            x_blindings=blindings,
            mode=self.mode,
        )
        synapse.proof_json = proof.to_bytes().decode("utf-8")
        synapse.prove_ms = (time.perf_counter() - t0) * 1000.0
        return synapse
