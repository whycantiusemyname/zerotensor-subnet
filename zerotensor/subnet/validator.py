"""
ZeroTensor Bittensor Subnet Validator.

Responsibilities:
1. Derive canonical epoch tasks from the Drand Quicknet / block-pinned beacon.
2. Read all miners' on-chain commitments from Subtensor (`get_all_commitments` / `get_commitment`).
3. Collect revealed ZK-ML proofs, verify every proof with 100% bit-exact deterministic arithmetic.
4. Compute Sybil-proof convex weights + automatic UID 0 burn target via `score_epoch`.
5. Submit weights on-chain via `subtensor.set_weights()` (compatible with CRv3 Commit-Reveal Weights).
6. Emit deterministic `EpochAuditReceipt` JSON artifacts so any third party can independently
   replay and verify zero weight-copying / zero favoritism.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Mapping, Sequence

from zerotensor.config import IncentiveConfig
from zerotensor.incentive.receipts import EpochAuditReceipt
from zerotensor.incentive.scoring import (
    EpochScoringOutput,
    MinerSubmission,
    SubnetLedgerState,
    score_epoch,
)
from zerotensor.ml.prover import ZKMLProof
from zerotensor.protocol.commitment import BatchCommitment, decode_commitment
from zerotensor.protocol.drand import EpochBeacon, InferenceTask, generate_epoch_tasks

logger = logging.getLogger("zerotensor.validator")


class ZeroTensorValidator:
    """Deterministic ZeroTensor Validator node."""

    def __init__(
        self,
        *,
        netuid: int,
        cfg: IncentiveConfig | None = None,
        wallet: object | None = None,
        subtensor: object | None = None,
        uid0_burn_uid: int = 0,
    ) -> None:
        self.netuid = netuid
        self.cfg = cfg or IncentiveConfig()
        self.wallet = wallet
        self.subtensor = subtensor
        self.uid0_burn_uid = uid0_burn_uid
        self.ledger = SubnetLedgerState()

    def fetch_on_chain_commitments(
        self,
        uid_to_hotkey: Mapping[int, str],
        default_commit_block: int,
        *,
        channel: int = 0,
        snapshot_block: int | None = None,
    ) -> dict[int, BatchCommitment | None]:
        """
        Read compact `zt1|...` commitments from Subtensor (v11 channel_commitment pinned at `snapshot_block`).
        Pinning reads to `beacon.commit_cutoff_block` defeats post-cutoff commitment overwrites (P0-2).
        """
        if self.subtensor is None:
            raise RuntimeError("Subtensor not attached")

        result: dict[int, BatchCommitment | None] = {}
        for uid, hk in uid_to_hotkey.items():
            raw: str | None = None
            c_block = default_commit_block
            try:
                if hasattr(self.subtensor, "identity") and hasattr(self.subtensor.identity, "channel_commitment"):
                    kw = {"block": snapshot_block} if snapshot_block is not None else {}
                    rec = self.subtensor.identity.channel_commitment(self.netuid, 0, channel, hk, **kw)
                    if rec is not None:
                        data_val = getattr(rec, "data", rec)
                        if isinstance(data_val, (bytes, bytearray)):
                            raw = data_val.decode("utf-8", errors="ignore")
                        elif isinstance(data_val, str):
                            raw = data_val
                        blk_val = getattr(rec, "block", None)
                        if isinstance(blk_val, int) and blk_val > 0:
                            c_block = blk_val
                elif hasattr(self.subtensor, "get_commitment"):
                    raw_res = self.subtensor.get_commitment(netuid=self.netuid, uid=uid)
                    if isinstance(raw_res, str) and raw_res:
                        raw = raw_res
            except Exception as exc:
                logger.debug("fetch commitment failed for uid=%s: %s", uid, exc)
            result[uid] = (
                decode_commitment(raw, commit_block=c_block, miner_hotkey=hk)
                if raw
                else None
            )
        return result

    def evaluate_epoch(
        self,
        *,
        beacon: EpochBeacon,
        tasks: Sequence[InferenceTask],
        submissions: Sequence[MinerSubmission],
        receipt_path: str | Path | None = None,
        submit_weights: bool = False,
        wait_for_inclusion: bool = True,
        model_ids: tuple[str, ...] | None = None,
    ) -> tuple[EpochScoringOutput, EpochAuditReceipt]:
        """
        Deterministically score one epoch, optionally submit weights on-chain,
        and export an independently auditable `EpochAuditReceipt`.
        """
        ledger_before = self.ledger.copy()
        output = score_epoch(
            netuid=self.netuid,
            beacon=beacon,
            tasks=tasks,
            submissions=submissions,
            ledger=self.ledger,
            cfg=self.cfg,
            uid0_burn_uid=self.uid0_burn_uid,
        )

        tx_extrinsic: str | None = None
        if submit_weights:
            tx_extrinsic = self.set_weights_on_chain(
                output.weights_by_uid, wait_for_inclusion=wait_for_inclusion
            )

        receipt = EpochAuditReceipt(
            netuid=self.netuid,
            beacon=beacon,
            task_count=len(tasks),
            ledger_before=ledger_before,
            submissions=list(submissions),
            recorded_weights=output.weights_by_uid,
            recorded_burn_weight=output.uid0_burn_weight,
            tx_extrinsic=tx_extrinsic,
            model_ids=model_ids,
            incentive_config=self.cfg,
            uid0_burn_uid=self.uid0_burn_uid,
        )
        if receipt_path is not None:
            receipt.save(receipt_path)
        return output, receipt

    def set_weights_on_chain(
        self,
        weights_by_uid: Mapping[int, float],
        *,
        wait_for_inclusion: bool = True,
        use_commit_reveal: bool = False,
    ) -> str:
        """Submit normalized weights to Subtensor (native Bittensor v11 CRv3 `commit_weights` or `set_weights`)."""
        if self.subtensor is None or self.wallet is None:
            raise RuntimeError("Subtensor and wallet required for set_weights_on_chain")
        if not weights_by_uid:
            return "skipped_empty_weights"

        uids = sorted(weights_by_uid.keys())
        weights = [float(weights_by_uid[u]) for u in uids]

        if hasattr(self.subtensor, "execute_tool"):
            import time

            cr_enabled = use_commit_reveal
            try:
                if hasattr(self.subtensor, "subnets") and hasattr(self.subtensor.subnets, "commit_reveal_enabled"):
                    cr_enabled = bool(self.subtensor.subnets.commit_reveal_enabled(self.netuid))
            except Exception:
                pass
            op = "commit_weights" if cr_enabled else "set_weights"
            last_err: Exception | None = None
            for attempt in range(6):
                try:
                    res = self.subtensor.execute_tool(
                        op,
                        {"netuid": self.netuid, "uids": uids, "weights": weights},
                        self.wallet,
                    )
                    ok = getattr(res, "success", True)
                    ext_id = getattr(res, "extrinsic_id", None) or getattr(res, "tx_hash", None) or str(res)
                    if ok:
                        return f"{op}:{ext_id}"
                    last_err = RuntimeError(f"{op} returned failure: {res}")
                except Exception as exc:
                    last_err = exc
                    msg = str(exc)
                    if "rate limit" in msg.lower() or "retry in" in msg.lower() or "not yet finalized" in msg.lower():
                        time.sleep(3.5)
                        continue
                    raise
                time.sleep(2.0)
            raise RuntimeError(f"{op} failed after retries: {last_err}")

        res = self.subtensor.set_weights(
            wallet=self.wallet,
            netuid=self.netuid,
            uids=uids,
            weights=weights,
            wait_for_inclusion=wait_for_inclusion,
            wait_for_finalization=False,
        )
        if isinstance(res, tuple):
            ok, msg = res[0], str(res[1])
            if not ok:
                raise RuntimeError(f"set_weights failed: {msg}")
            return msg
        ok = getattr(res, "success", bool(res))
        msg = str(getattr(res, "message", res))
        if not ok:
            raise RuntimeError(f"set_weights failed: {msg}")
        return msg
