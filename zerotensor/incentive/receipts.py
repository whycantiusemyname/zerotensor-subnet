"""
Deterministic Epoch Audit Receipt Exporter & Standalone Third-Party Replay Verifier.

Allows any judge, validator, or staker to take a JSON receipt from any epoch (localnet or testnet),
re-run ALL cryptographic ZK-ML verifications from scratch, recompute exact weights bit-for-bit,
and compare against the receipt. This offline check does not query chain storage.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence

from zerotensor.config import IncentiveConfig
from zerotensor.incentive.scoring import (
    EpochScoringOutput,
    MinerSubmission,
    SubnetLedgerState,
    score_epoch,
)
from zerotensor.ml.models import has_archived_model
from zerotensor.ml.prover import ZKMLProof
from zerotensor.protocol.commitment import BatchCommitment, decode_commitment, encode_commitment
from zerotensor.protocol.drand import EpochBeacon, generate_epoch_tasks


@dataclass(frozen=True)
class EpochAuditReceipt:
    netuid: int
    beacon: EpochBeacon
    task_count: int
    ledger_before: SubnetLedgerState
    submissions: list[MinerSubmission]
    recorded_weights: dict[int, float]
    recorded_burn_weight: float
    tx_extrinsic: str | None = None
    model_ids: tuple[str, ...] | None = None
    incentive_config: IncentiveConfig | None = None
    uid0_burn_uid: int = 0

    def to_dict(self) -> dict[str, object]:
        body: dict[str, object] = {
            "netuid": self.netuid,
            "beacon": {
                "epoch": self.beacon.epoch,
                "open_block": self.beacon.open_block,
                "commit_cutoff_block": self.beacon.commit_cutoff_block,
                "drand_round": self.beacon.drand_round,
                "randomness_hex": self.beacon.randomness_hex,
                "source": self.beacon.source,
            },
            "task_count": self.task_count,
            "model_ids": list(self.model_ids) if self.model_ids is not None else None,
            "incentive_config": asdict(self.incentive_config) if self.incentive_config is not None else None,
            "uid0_burn_uid": self.uid0_burn_uid,
            "ledger_before": {
                "standing_champion_utility": self.ledger_before.standing_champion_utility,
                "cooldown_until_epoch": self.ledger_before.cooldown_until_epoch,
            },
            "submissions": [
                {
                    "uid": s.uid,
                    "hotkey": s.hotkey,
                    "commitment": encode_commitment(s.commitment) if s.commitment else None,
                    "commit_block": s.commitment.commit_block if s.commitment else 0,
                    "revealed_proofs": {tid: p.to_dict() for tid, p in s.revealed_proofs.items()},
                }
                for s in self.submissions
            ],
            "recorded_weights": {str(k): v for k, v in self.recorded_weights.items()},
            "recorded_burn_weight": self.recorded_burn_weight,
            "tx_extrinsic": self.tx_extrinsic,
        }
        canonical = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        body["receipt_sha256"] = hashlib.sha256(canonical).hexdigest()
        return body

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return p

    @classmethod
    def load(cls, path: str | Path) -> EpochAuditReceipt:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        # The original Epoch 3 writer appends an informational HTTP audit after
        # hashing the core. Keep its scope explicit and preserve historical anchors.
        core = dict(d)
        digest = core.pop("receipt_sha256", None)
        audit = core.pop("dual_validator_axon_audit", None)
        canonical = json.dumps(core, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if digest != hashlib.sha256(canonical).hexdigest():
            raise ValueError("Missing or mismatched receipt_sha256")
        if audit is not None:
            for key in ("validator_a", "validator_b"):
                if audit[key]["independent_weights"] != d["recorded_weights"]:
                    raise ValueError(f"Inconsistent {key} weights in supplementary audit")
        b = d["beacon"]
        beacon = EpochBeacon(
            epoch=int(b["epoch"]),
            open_block=int(b["open_block"]),
            commit_cutoff_block=int(b["commit_cutoff_block"]),
            drand_round=int(b["drand_round"]),
            randomness_hex=str(b["randomness_hex"]),
            source=str(b["source"]),
        )
        lb = d["ledger_before"]
        ledger_before = SubnetLedgerState(
            standing_champion_utility=float(lb["standing_champion_utility"]),
            cooldown_until_epoch={k: int(v) for k, v in lb["cooldown_until_epoch"].items()},
        )
        subs: list[MinerSubmission] = []
        for s in d["submissions"]:
            comm: BatchCommitment | None = None
            if s["commitment"] is not None:
                comm = decode_commitment(
                    str(s["commitment"]),
                    commit_block=int(s["commit_block"]),
                    miner_hotkey=str(s["hotkey"]),
                )
            proofs = {
                tid: ZKMLProof.from_dict(pd) for tid, pd in s["revealed_proofs"].items()
            }
            subs.append(
                MinerSubmission(
                    uid=int(s["uid"]),
                    hotkey=str(s["hotkey"]),
                    commitment=comm,
                    revealed_proofs=proofs,
                )
            )
        raw_mids = d.get("model_ids")
        model_ids = tuple(str(m) for m in raw_mids) if isinstance(raw_mids, list) else None
        raw_cfg = d.get("incentive_config")
        inc_cfg = IncentiveConfig(**raw_cfg) if isinstance(raw_cfg, dict) else None
        return cls(
            netuid=int(d["netuid"]),
            beacon=beacon,
            task_count=int(d["task_count"]),
            ledger_before=ledger_before,
            submissions=subs,
            recorded_weights={int(k): float(v) for k, v in d["recorded_weights"].items()},
            recorded_burn_weight=float(d["recorded_burn_weight"]),
            tx_extrinsic=d.get("tx_extrinsic"),
            model_ids=model_ids,
            incentive_config=inc_cfg,
            uid0_burn_uid=int(d.get("uid0_burn_uid", 0)),
        )


def replay_verify_receipt(
    receipt: EpochAuditReceipt, cfg: IncentiveConfig | None = None
) -> tuple[bool, float, EpochScoringOutput]:
    """
    Independently replay all ZK proofs & scoring from `receipt`.
    Returns `(exact_match, max_abs_diff, recomputed_output)`.
    """
    effective_cfg = cfg if cfg is not None else (receipt.incentive_config or IncentiveConfig())
    pinned_model_roots: dict[str, str] = {}
    for sub in receipt.submissions:
        for prf in sub.revealed_proofs.values():
            if prf.model_id not in pinned_model_roots and has_archived_model(prf.model_id, prf.model_root):
                pinned_model_roots[prf.model_id] = prf.model_root
    tasks = generate_epoch_tasks(
        netuid=receipt.netuid,
        beacon=receipt.beacon,
        count=receipt.task_count,
        model_ids=receipt.model_ids,
        pinned_model_roots=pinned_model_roots or None,
    )
    out = score_epoch(
        netuid=receipt.netuid,
        beacon=receipt.beacon,
        tasks=tasks,
        submissions=receipt.submissions,
        ledger=receipt.ledger_before.copy(),
        cfg=effective_cfg,
        uid0_burn_uid=receipt.uid0_burn_uid,
    )
    all_uids = set(receipt.recorded_weights) | set(out.weights_by_uid)
    max_diff = max(
        (abs(receipt.recorded_weights.get(u, 0.0) - out.weights_by_uid.get(u, 0.0)) for u in all_uids),
        default=0.0,
    )
    burn_diff = abs(receipt.recorded_burn_weight - out.uid0_burn_weight)
    max_diff = max(max_diff, burn_diff)
    return max_diff == 0.0, max_diff, out
