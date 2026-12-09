"""
Compact On-Chain Batch Commitment Codec for Subtensor `set_commitment` / `commit`.

Format (strictly < 128 bytes, fits Subtensor raw commitment limits with zero overhead):
  `zt1|<epoch>|<task_count>|<total_proof_bytes>|<batch_root_hex32>`

Why on-chain batch commitments?
1. Anchors each miner's completed proof batch to an exact Subtensor commit block BEFORE reveal.
2. Eliminates post-reveal copying and validator wall-clock HTTP jitter.
3. Enables 100% bit-exact validator replay and independent third-party audit (`zerotensor verify-receipt`).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Sequence

from zerotensor.config import PROTOCOL_VERSION


@dataclass(frozen=True)
class BatchCommitment:
    version: str
    epoch: int
    task_count: int
    total_proof_bytes: int
    batch_root: str  # 64-char hex (256-bit BLAKE2b root of ordered hotkey-bound proof digests)
    commit_block: int = 0
    miner_hotkey: str = ""


def compute_batch_root(
    *,
    netuid: int,
    epoch: int,
    miner_hotkey: str,
    task_proof_digests: Sequence[tuple[str, str]],
) -> str:
    """
    Compute deterministic 256-bit hotkey-bound batch commitment root over ordered `(task_id, proof_digest_hex)` pairs.
    Provides 128-bit birthday collision resistance while staying < 96 bytes on-chain.
    """
    h = hashlib.blake2b(digest_size=32)
    h.update(f"{PROTOCOL_VERSION}|{netuid}|{epoch}|{miner_hotkey}".encode("utf-8"))
    for task_id, proof_digest in sorted(task_proof_digests, key=lambda x: x[0]):
        h.update(b"|")
        h.update(task_id.encode("utf-8"))
        h.update(b":")
        h.update(proof_digest.encode("utf-8"))
    return h.hexdigest()


def encode_commitment(commitment: BatchCommitment) -> str:
    return (
        f"{commitment.version}|{commitment.epoch}|{commitment.task_count}|"
        f"{commitment.total_proof_bytes}|{commitment.batch_root}"
    )


def decode_commitment(
    raw: str, *, commit_block: int = 0, miner_hotkey: str = ""
) -> BatchCommitment | None:
    """Parse compact on-chain commitment string; returns None on malformed input."""
    try:
        parts = raw.strip().split("|")
        if len(parts) != 5:
            return None
        ver, ep_s, cnt_s, bytes_s, root = parts
        if ver != PROTOCOL_VERSION:
            return None
        ep = int(ep_s)
        cnt = int(cnt_s)
        pbytes = int(bytes_s)
        if ep < 0 or cnt < 0 or pbytes < 0 or len(root) != 64 or root != root.lower():
            return None
        if any(ch not in "0123456789abcdef" for ch in root):
            return None
        return BatchCommitment(
            version=ver,
            epoch=ep,
            task_count=cnt,
            total_proof_bytes=pbytes,
            batch_root=root,
            commit_block=commit_block,
            miner_hotkey=miner_hotkey,
        )
    except Exception:
        return None
