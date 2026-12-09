"""Deterministic fixed-point integer <-> F_n encoding (zero floating-point consensus drift)."""

from __future__ import annotations

from typing import Sequence

from zerotensor.config import FIXED_POINT_SCALE
from zerotensor.crypto.field import N, field_to_signed_int, int_to_field


def quantize_scalar(val: float, scale: int = FIXED_POINT_SCALE) -> int:
    """Round float to exact signed integer at fixed-point scale."""
    return int(round(val * scale))


def quantize_vector(values: Sequence[float], scale: int = FIXED_POINT_SCALE) -> list[int]:
    return [quantize_scalar(v, scale) for v in values]


def quantize_matrix(
    rows: Sequence[Sequence[float]], scale: int = FIXED_POINT_SCALE
) -> list[list[int]]:
    return [[quantize_scalar(v, scale) for v in row] for row in rows]


def signed_to_field_vec(values: Sequence[int]) -> list[int]:
    return [int_to_field(v) for v in values]


def field_to_signed_vec(values: Sequence[int]) -> list[int]:
    return [field_to_signed_int(v) for v in values]


def dequantize_output(
    logits_signed: Sequence[int], effective_scale: float = float(FIXED_POINT_SCALE**3)
) -> list[float]:
    return [v / effective_scale for v in logits_signed]
