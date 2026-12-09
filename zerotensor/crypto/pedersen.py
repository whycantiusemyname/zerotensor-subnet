"""
Real secp256k1 Pedersen Commitments, Schnorr Zero-Opening Proofs, and Okamoto Square Sigma Protocol.

Built on libsecp256k1 via `coincurve` (C-level constant-time elliptic curve arithmetic) with
explicit Point-at-Infinity handling so zero scalars and exact cancellations never fail.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Sequence

from coincurve import PublicKey

from zerotensor.config import PEDERSEN_H_DOMAIN
from zerotensor.crypto.field import N, random_scalar
from zerotensor.crypto.transcript import Transcript

INFINITY_BYTES: bytes = b"\x00" * 33


def _scalar_to_bytes(s: int) -> bytes:
    return (s % N).to_bytes(32, "big")


class Point:
    """Immutable secp256k1 elliptic curve point supporting the identity (infinity) element."""

    __slots__ = ("_pk",)

    def __init__(self, pk: PublicKey | None) -> None:
        self._pk = pk

    @classmethod
    def infinity(cls) -> Point:
        return cls(None)

    @classmethod
    def from_bytes(cls, data: bytes) -> Point:
        if len(data) != 33:
            raise ValueError(f"Expected 33-byte compressed point, got {len(data)}")
        if data == INFINITY_BYTES:
            return cls(None)
        return cls(PublicKey(data))

    @classmethod
    def from_hex(cls, h: str) -> Point:
        # Strict canonical lowercase 66-char hex (prevents whitespace/uppercase malleability)
        if not isinstance(h, str) or len(h) != 66 or h != h.lower():
            raise ValueError("Point hex must be canonical 66-character lowercase hex")
        if any(ch not in "0123456789abcdef" for ch in h):
            raise ValueError("Point hex contains non-hex characters")
        return cls.from_bytes(bytes.fromhex(h))

    @property
    def is_infinity(self) -> bool:
        return self._pk is None

    def to_bytes(self) -> bytes:
        if self._pk is None:
            return INFINITY_BYTES
        return self._pk.format(compressed=True)

    def to_hex(self) -> str:
        return self.to_bytes().hex()

    def neg(self) -> Point:
        if self._pk is None:
            return self
        # Negate via scalar multiplication by (N - 1)
        return Point(self._pk.multiply(_scalar_to_bytes(N - 1)))

    def mul(self, scalar: int) -> Point:
        s = scalar % N
        if self._pk is None or s == 0:
            return Point.infinity()
        if s == 1:
            return self
        return Point(self._pk.multiply(_scalar_to_bytes(s)))

    def add(self, other: Point) -> Point:
        if self._pk is None:
            return other
        if other._pk is None:
            return self
        # Detect exact inverse P + (-P) == O (secp256k1 compressed: same x, opposite parity 0x02 vs 0x03)
        b1 = self.to_bytes()
        b2 = other.to_bytes()
        if b1[1:] == b2[1:] and b1[0] != b2[0]:
            return Point.infinity()
        return Point(PublicKey.combine_keys([self._pk, other._pk]))

    def sub(self, other: Point) -> Point:
        return self.add(other.neg())

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Point):
            return False
        return self.to_bytes() == other.to_bytes()

    def __repr__(self) -> str:
        return f"Point({self.to_hex()[:16]}...)"


def _derive_generator_g() -> Point:
    return Point(PublicKey.from_valid_secret(_scalar_to_bytes(1)))


def _derive_generator_h() -> Point:
    """
    Nothing-up-my-sleeve independent generator H via deterministic hash-to-curve.
    No party knows log_G(H), ensuring computational binding without trusted setup.
    """
    counter = 0
    while True:
        digest = hashlib.sha256(PEDERSEN_H_DOMAIN + counter.to_bytes(4, "big")).digest()
        candidate = b"\x02" + digest
        try:
            return Point(PublicKey(candidate))
        except Exception:
            counter += 1


class Pedersen:
    """Homomorphic Pedersen Commitment scheme C(v, r) = v*G + r*H over secp256k1."""

    G: Point = _derive_generator_g()
    H: Point = _derive_generator_h()

    @classmethod
    def commit(cls, value: int, blinding: int) -> Point:
        v = value % N
        r = blinding % N
        # Fast path: use libsecp256k1 precomputed G-table via from_valid_secret when v != 0
        p_v = Point(PublicKey.from_valid_secret(_scalar_to_bytes(v))) if v != 0 else Point.infinity()
        p_r = cls.H.mul(r) if r != 0 else Point.infinity()
        return p_v.add(p_r)

    @classmethod
    def commit_vector(cls, values: Sequence[int]) -> tuple[list[Point], list[int]]:
        """Commit element-wise to a vector of field values with fresh uniform blindings."""
        commitments: list[Point] = []
        blindings: list[int] = []
        for v in values:
            r = random_scalar()
            commitments.append(cls.commit(v, r))
            blindings.append(r)
        return commitments, blindings

    @classmethod
    def linear_combine(cls, points: Sequence[Point], coeffs: Sequence[int]) -> Point:
        """Compute sum_i coeffs[i] * points[i] using batched libsecp256k1 combine_keys."""
        if len(points) != len(coeffs):
            raise ValueError(f"linear_combine length mismatch: {len(points)} vs {len(coeffs)}")
        raw_pks: list[PublicKey] = []
        for pt, c in zip(points, coeffs):
            prod = pt.mul(c)
            if prod._pk is not None:
                raw_pks.append(prod._pk)
        if not raw_pks:
            return Point.infinity()
        if len(raw_pks) == 1:
            return Point(raw_pks[0])
        try:
            return Point(PublicKey.combine_keys(raw_pks))
        except Exception:
            # Fallback handles exact intermediate cancellation to Point at Infinity
            acc = Point(raw_pks[0])
            for pk in raw_pks[1:]:
                acc = acc.add(Point(pk))
            return acc


@dataclass(frozen=True)
class SchnorrZeroProof:
    """
    Non-interactive Schnorr proof of knowledge of `r` such that C = 0*G + r*H.
    Because log_H(G) is unknown, this proves the committed value equals 0 mod N
    in perfect zero-knowledge.
    """

    r_point_hex: str
    z_scalar: int

    def to_dict(self) -> dict[str, object]:
        return {"R": self.r_point_hex, "z": hex(self.z_scalar)}

    @classmethod
    def from_dict(cls, d: dict[str, object]) -> SchnorrZeroProof:
        return cls(r_point_hex=str(d["R"]), z_scalar=int(str(d["z"]), 16))


def prove_zero_opening(
    commitment: Point, blinding: int, transcript: Transcript, label: bytes
) -> SchnorrZeroProof:
    """Prove `commitment == blinding * H` (committed value is 0 mod N)."""
    k = random_scalar()
    r_point = Pedersen.H.mul(k)
    transcript.append_point(label + b":C", commitment.to_bytes())
    transcript.append_point(label + b":R", r_point.to_bytes())
    e = transcript.challenge_scalar(label + b":e")
    z = (k + e * (blinding % N)) % N
    return SchnorrZeroProof(r_point_hex=r_point.to_hex(), z_scalar=z)


def verify_zero_opening(
    commitment: Point, proof: SchnorrZeroProof, transcript: Transcript, label: bytes
) -> bool:
    """Verify Schnorr proof that `commitment == r * H`."""
    try:
        r_point = Point.from_hex(proof.r_point_hex)
    except Exception:
        return False
    if not (0 <= proof.z_scalar < N):
        return False
    transcript.append_point(label + b":C", commitment.to_bytes())
    transcript.append_point(label + b":R", r_point.to_bytes())
    e = transcript.challenge_scalar(label + b":e")
    lhs = Pedersen.H.mul(proof.z_scalar)
    rhs = r_point.add(commitment.mul(e))
    return lhs == rhs


@dataclass(frozen=True)
class OkamotoSquareProof:
    """
    Zero-Knowledge Okamoto/Groth Sigma Protocol proving:
      C_z  = z * G + r_z * H
      C_sq = z^2 * G + r_sq * H
    without revealing z, z^2, r_z, or r_sq.
    """

    t1_hex: str
    t2_hex: str
    s_z: int
    s_rz: int
    s_rp: int

    def to_dict(self) -> dict[str, object]:
        return {
            "T1": self.t1_hex,
            "T2": self.t2_hex,
            "sz": hex(self.s_z),
            "srz": hex(self.s_rz),
            "srp": hex(self.s_rp),
        }

    @classmethod
    def from_dict(cls, d: dict[str, object]) -> OkamotoSquareProof:
        return cls(
            t1_hex=str(d["T1"]),
            t2_hex=str(d["T2"]),
            s_z=int(str(d["sz"]), 16),
            s_rz=int(str(d["srz"]), 16),
            s_rp=int(str(d["srp"]), 16),
        )


def prove_square(
    c_z: Point,
    c_sq: Point,
    z: int,
    r_z: int,
    r_sq: int,
    transcript: Transcript,
    label: bytes,
) -> OkamotoSquareProof:
    """Prove C_sq commits to z^2 where C_z commits to z."""
    z_m = z % N
    rz_m = r_z % N
    r_prime = (r_sq - z_m * rz_m) % N

    k_z = random_scalar()
    k_rz = random_scalar()
    k_rp = random_scalar()

    t1 = Pedersen.G.mul(k_z).add(Pedersen.H.mul(k_rz))
    t2 = c_z.mul(k_z).add(Pedersen.H.mul(k_rp))

    transcript.append_point(label + b":Cz", c_z.to_bytes())
    transcript.append_point(label + b":Csq", c_sq.to_bytes())
    transcript.append_point(label + b":T1", t1.to_bytes())
    transcript.append_point(label + b":T2", t2.to_bytes())
    e = transcript.challenge_scalar(label + b":e")

    s_z = (k_z + e * z_m) % N
    s_rz = (k_rz + e * rz_m) % N
    s_rp = (k_rp + e * r_prime) % N
    return OkamotoSquareProof(
        t1_hex=t1.to_hex(),
        t2_hex=t2.to_hex(),
        s_z=s_z,
        s_rz=s_rz,
        s_rp=s_rp,
    )


def verify_square(
    c_z: Point,
    c_sq: Point,
    proof: OkamotoSquareProof,
    transcript: Transcript,
    label: bytes,
) -> bool:
    """Verify Okamoto square Sigma proof."""
    try:
        t1 = Point.from_hex(proof.t1_hex)
        t2 = Point.from_hex(proof.t2_hex)
    except Exception:
        return False
    if not (0 <= proof.s_z < N and 0 <= proof.s_rz < N and 0 <= proof.s_rp < N):
        return False

    transcript.append_point(label + b":Cz", c_z.to_bytes())
    transcript.append_point(label + b":Csq", c_sq.to_bytes())
    transcript.append_point(label + b":T1", t1.to_bytes())
    transcript.append_point(label + b":T2", t2.to_bytes())
    e = transcript.challenge_scalar(label + b":e")

    lhs1 = Pedersen.G.mul(proof.s_z).add(Pedersen.H.mul(proof.s_rz))
    rhs1 = t1.add(c_z.mul(e))
    if lhs1 != rhs1:
        return False

    lhs2 = c_z.mul(proof.s_z).add(Pedersen.H.mul(proof.s_rp))
    rhs2 = t2.add(c_sq.mul(e))
    return lhs2 == rhs2
