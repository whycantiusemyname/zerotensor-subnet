"""Bittensor Synapse definitions for ZeroTensor live Axon/Dendrite proof reveal & organic gateway routing."""

from __future__ import annotations

from typing import Optional

try:
    import bittensor as bt

    _BaseSynapse = bt.Synapse
except Exception:
    from pydantic import BaseModel

    _BaseSynapse = BaseModel  # type: ignore[assignment]


class ZKMLTaskSynapse(_BaseSynapse):  # type: ignore[misc,valid-type]
    """
    Live organic private-inference proving request (Validator/Gateway -> Miner).
    The miner receives the model_id, committed inputs + encrypted/private witness channel,
    and returns a hotkey-bound ZKMLProof JSON string.
    """

    netuid: int = 1
    epoch: int = 0
    drand_beacon: str = ""
    task_id: str = ""
    model_id: str = "credit-risk-v1"
    x_signed: list[int] = []
    c_x_hex: list[str] = []
    x_blindings_hex: list[str] = []

    # Response fields populated by Miner
    proof_json: Optional[str] = None
    prove_ms: Optional[float] = None

    def deserialize(self) -> Optional[str]:
        return self.proof_json


class ProofRevealSynapse(_BaseSynapse):  # type: ignore[misc,valid-type]
    """
    Reveal query (Validator -> Miner) after commit_cutoff_block:
    Validator requests the revealed proof batch matching the miner's on-chain commitment.
    """

    netuid: int = 1
    epoch: int = 0
    expected_batch_root: str = ""

    # Response populated by Miner: mapping task_id -> serialized ZKMLProof JSON
    revealed_proofs: dict[str, str] = {}

    def deserialize(self) -> dict[str, str]:
        return self.revealed_proofs
