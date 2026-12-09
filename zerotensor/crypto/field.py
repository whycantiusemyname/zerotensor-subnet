"""Exact finite-field arithmetic over secp256k1 scalar field F_n and Multilinear Extension (MLE) utilities."""

from __future__ import annotations

import secrets
from typing import Sequence

from zerotensor.config import SECP256K1_ORDER

N: int = SECP256K1_ORDER


def mod_add(a: int, b: int) -> int:
    return (a + b) % N


def mod_sub(a: int, b: int) -> int:
    return (a - b) % N


def mod_mul(a: int, b: int) -> int:
    return (a * b) % N


def mod_inv(a: int) -> int:
    a_mod = a % N
    if a_mod == 0:
        raise ZeroDivisionError("Cannot invert 0 in F_n")
    return pow(a_mod, N - 2, N)


def random_scalar() -> int:
    """Cryptographically secure uniform scalar in [1, N-1]."""
    return secrets.randbelow(N - 1) + 1


def int_to_field(x: int) -> int:
    """Encode signed integer into F_n."""
    return x % N


def field_to_signed_int(x: int) -> int:
    """Decode centered F_n element back into signed integer."""
    x_mod = x % N
    if x_mod > N // 2:
        return x_mod - N
    return x_mod


def next_pow2(k: int) -> int:
    if k <= 1:
        return 1
    return 1 << (k - 1).bit_length()


def num_vars(length: int) -> int:
    """Number of boolean variables v such that 2^v == next_pow2(length)."""
    p = next_pow2(length)
    return max(0, p.bit_length() - 1)


def pad_to_pow2(values: Sequence[int]) -> list[int]:
    """Pad field vector with zeros to the next power of two (at least 2 for >=1 variable)."""
    target = max(2, next_pow2(len(values)))
    out = [int(v) % N for v in values]
    if len(out) < target:
        out.extend([0] * (target - len(out)))
    return out


def eq_evals(r: Sequence[int]) -> list[int]:
    """
    Compute full table of eq(r, b) for all b in {0, 1}^v using MSB-first ordering:
      b = (b_0, b_1, ..., b_{v-1}) -> index = sum_{j} b_j * 2^{v-1-j}.
    Runs in O(2^v) field multiplications.
    """
    table = [1]
    for ri in r:
        ri_mod = ri % N
        one_minus = (1 - ri_mod) % N
        next_table = [0] * (len(table) * 2)
        for idx, val in enumerate(table):
            next_table[2 * idx] = (val * one_minus) % N
            next_table[2 * idx + 1] = (val * ri_mod) % N
        table = next_table
    return table


def eq_point(r: Sequence[int], s: Sequence[int]) -> int:
    """Evaluate eq(r, s) = prod_j (r_j * s_j + (1 - r_j) * (1 - s_j)) in O(v)."""
    if len(r) != len(s):
        raise ValueError(f"eq_point dimension mismatch: {len(r)} vs {len(s)}")
    acc = 1
    for rj, sj in zip(r, s):
        rj_m = rj % N
        sj_m = sj % N
        term = (rj_m * sj_m + (1 - rj_m) * (1 - sj_m)) % N
        acc = (acc * term) % N
    return acc


def eval_mle(values: Sequence[int], r: Sequence[int]) -> int:
    """Evaluate multilinear extension f~(r) in O(2^v) via MSB-first folding."""
    layer = [int(v) % N for v in values]
    expected = 1 << len(r)
    if len(layer) != expected:
        raise ValueError(f"MLE table length {len(layer)} != 2^{len(r)} ({expected})")
    for rj in r:
        rj_m = rj % N
        half = len(layer) >> 1
        # MSB-first: index 0..half-1 has b_j=0, index half..2*half-1 has b_j=1
        nxt = [0] * half
        for i in range(half):
            v0 = layer[i]
            v1 = layer[i + half]
            nxt[i] = (v0 + rj_m * (v1 - v0)) % N
        layer = nxt
    return layer[0]


def eval_poly(coeffs: Sequence[int], x: int) -> int:
    """Evaluate univariate polynomial sum_k coeffs[k] * x^k via Horner's rule."""
    x_m = x % N
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x_m + c) % N
    return acc


def interpolate_univariate_012(y0: int, y1: int, y2: int) -> tuple[int, int, int]:
    """
    Interpolate degree-2 polynomial p(X) = c0 + c1*X + c2*X^2 from evaluations at X = 0, 1, 2.
    """
    inv2 = (N + 1) // 2
    c0 = y0 % N
    c2 = ((y2 - 2 * y1 + y0) * inv2) % N
    c1 = (y1 - y0 - c2) % N
    return (c0, c1, c2)


def interpolate_univariate_0123(
    y0: int, y1: int, y2: int, y3: int
) -> tuple[int, int, int, int]:
    """
    Interpolate degree-3 polynomial p(X) = c0 + c1*X + c2*X^2 + c3*X^3 from X = 0, 1, 2, 3.
    Uses exact Newton forward differences over F_n.
    """
    inv2 = (N + 1) // 2
    inv6 = mod_inv(6)

    d1_0 = (y1 - y0) % N
    d1_1 = (y2 - y1) % N
    d1_2 = (y3 - y2) % N

    d2_0 = (d1_1 - d1_0) % N
    d2_1 = (d1_2 - d1_1) % N

    d3_0 = (d2_1 - d2_0) % N

    # p(X) = y0 + d1_0*X + d2_0*X(X-1)/2 + d3_0*X(X-1)(X-2)/6
    # X(X-1)(X-2) = X^3 - 3X^2 + 2X
    c3 = (d3_0 * inv6) % N
    c2 = (d2_0 * inv2 - 3 * c3) % N
    c1 = (d1_0 - d2_0 * inv2 + 2 * c3) % N
    c0 = y0 % N
    return (c0, c1, c2, c3)
