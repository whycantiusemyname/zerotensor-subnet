"""Domain-separated BLAKE2b Fiat-Shamir transcript with cryptographic hotkey & epoch binding."""

from __future__ import annotations

import hashlib
from typing import Iterable

from zerotensor.config import TRANSCRIPT_DOMAIN
from zerotensor.crypto.field import N


class Transcript:
    """
    Deterministic Fiat-Shamir sponge built on BLAKE2b-512 with length-prefixed frames.

    CRITICAL ANTI-COPYING PROPERTY:
    Every proof transcript is initialized with:
      (netuid, epoch, drand_beacon_hex, task_id, miner_hotkey, model_root)
    so every challenge scalar derived during proving/verification is cryptographically
    bound to the specific miner's SS58 hotkey and epoch randomness beacon.
    """

    def __init__(self, domain: bytes = TRANSCRIPT_DOMAIN) -> None:
        self._state = hashlib.blake2b(domain, digest_size=64).digest()
        self._counter = 0

    def bind_context(
        self,
        *,
        netuid: int,
        epoch: int,
        drand_beacon: str,
        task_id: str,
        miner_hotkey: str,
        model_root: str,
    ) -> None:
        """Bind subnet, epoch, Drand beacon, task, miner hotkey, and model commitment."""
        self.append_bytes(b"netuid", netuid.to_bytes(4, "big"))
        self.append_bytes(b"epoch", epoch.to_bytes(8, "big"))
        self.append_bytes(b"drand", drand_beacon.encode("utf-8"))
        self.append_bytes(b"task_id", task_id.encode("utf-8"))
        self.append_bytes(b"miner_hotkey", miner_hotkey.encode("utf-8"))
        self.append_bytes(b"model_root", model_root.encode("utf-8"))

    def append_bytes(self, label: bytes, data: bytes) -> None:
        h = hashlib.blake2b(digest_size=64)
        h.update(self._state)
        h.update(b"|A|")
        h.update(len(label).to_bytes(4, "big"))
        h.update(label)
        h.update(len(data).to_bytes(4, "big"))
        h.update(data)
        self._state = h.digest()

    def append_scalar(self, label: bytes, value: int) -> None:
        self.append_bytes(label, (value % N).to_bytes(32, "big"))

    def append_scalars(self, label: bytes, values: Iterable[int]) -> None:
        buf = bytearray()
        for v in values:
            buf.extend((v % N).to_bytes(32, "big"))
        self.append_bytes(label, bytes(buf))

    def append_point(self, label: bytes, compressed_bytes: bytes) -> None:
        self.append_bytes(label, compressed_bytes)

    def challenge_scalar(self, label: bytes) -> int:
        """Squeeze a non-zero uniform challenge scalar in [1, N-1]."""
        while True:
            self._counter += 1
            h = hashlib.blake2b(digest_size=64)
            h.update(self._state)
            h.update(b"|C|")
            h.update(self._counter.to_bytes(8, "big"))
            h.update(len(label).to_bytes(4, "big"))
            h.update(label)
            digest = h.digest()
            # Absorb squeeze output into state for domain chaining
            self._state = hashlib.blake2b(self._state + digest, digest_size=64).digest()
            cand = int.from_bytes(digest[:32], "big") % N
            if cand != 0:
                return cand

    def challenge_vector(self, label: bytes, length: int) -> list[int]:
        return [
            self.challenge_scalar(label + b":" + str(i).encode("ascii"))
            for i in range(length)
        ]

    def digest_hex(self) -> str:
        return hashlib.blake2b(self._state, digest_size=32).hexdigest()
