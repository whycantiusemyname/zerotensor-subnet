"""Cryptographic unit tests: F_n arithmetic, secp256k1 Pedersen, Schnorr, Okamoto Square, and Libra ZK-Sumcheck."""

from __future__ import annotations

import pytest

from zerotensor.crypto.field import (
    N,
    eq_evals,
    eval_mle,
    interpolate_univariate_012,
    interpolate_univariate_0123,
    eval_poly,
    random_scalar,
)
from zerotensor.crypto.pedersen import (
    Pedersen,
    Point,
    prove_square,
    prove_zero_opening,
    verify_square,
    verify_zero_opening,
)
from zerotensor.crypto.transcript import Transcript
from zerotensor.crypto.zk_sumcheck import (
    prove_linear_sumcheck,
    prove_quadratic_sumcheck,
    verify_linear_sumcheck,
    verify_quadratic_sumcheck,
)


def test_point_infinity_and_cancellation() -> None:
    p = Pedersen.G.mul(12345)
    neg_p = p.neg()
    assert p.add(neg_p).is_infinity
    assert p.sub(p).is_infinity
    assert p.mul(0).is_infinity
    assert Point.infinity().add(p) == p
    assert Pedersen.commit(0, 0).is_infinity


def test_interpolation_exact() -> None:
    # Degree 2: 7 + 11x + 13x^2
    c = (7, 11, 13)
    ys = [eval_poly(c, x) for x in (0, 1, 2)]
    assert interpolate_univariate_012(*ys) == c

    # Degree 3: 5 + 19x + 23x^2 + 29x^3
    c3 = (5, 19, 23, 29)
    ys3 = [eval_poly(c3, x) for x in (0, 1, 2, 3)]
    assert interpolate_univariate_0123(*ys3) == c3


def test_schnorr_zero_opening_completeness_and_soundness() -> None:
    r = random_scalar()
    c_zero = Pedersen.commit(0, r)
    tr_p = Transcript()
    prf = prove_zero_opening(c_zero, r, tr_p, b"zero-test")

    tr_v = Transcript()
    assert verify_zero_opening(c_zero, prf, tr_v, b"zero-test")

    # Non-zero committed value must fail verification
    c_nonzero = Pedersen.commit(1, r)
    tr_bad = Transcript()
    assert not verify_zero_opening(c_nonzero, prf, tr_bad, b"zero-test")


def test_okamoto_square_completeness_and_soundness() -> None:
    z = 424242
    r_z = random_scalar()
    r_sq = random_scalar()
    c_z = Pedersen.commit(z, r_z)
    c_sq = Pedersen.commit((z * z) % N, r_sq)

    tr_p = Transcript()
    prf = prove_square(c_z, c_sq, z, r_z, r_sq, tr_p, b"sq")
    tr_v = Transcript()
    assert verify_square(c_z, c_sq, prf, tr_v, b"sq")

    # Forged square commitment z^2 + 1 must fail!
    c_sq_forged = Pedersen.commit((z * z + 1) % N, r_sq)
    tr_bad = Transcript()
    assert not verify_square(c_z, c_sq_forged, prf, tr_bad, b"sq")


def test_linear_zk_sumcheck_completeness_and_forgery_rejection() -> None:
    w = [3, 7, 11, 13, 17, 19, 23, 29]
    x = [5, 2, 9, 4, 8, 1, 6, 3]
    c_x, r_x = Pedersen.commit_vector(x)
    claim = sum(wi * xi for wi, xi in zip(w, x)) % N
    r_claim = random_scalar()
    c_claim = Pedersen.commit(claim, r_claim)

    tr_p = Transcript()
    prf, r_p = prove_linear_sumcheck(w, x, r_x, c_claim, claim, r_claim, tr_p, b"lin")
    tr_v = Transcript()
    ok, r_v = verify_linear_sumcheck(w, c_x, c_claim, prf, tr_v, b"lin")
    assert ok
    assert r_p == r_v

    # Forged claim (+1) must be rejected
    c_claim_bad = Pedersen.commit((claim + 1) % N, r_claim)
    tr_bad = Transcript()
    ok_bad, _ = verify_linear_sumcheck(w, c_x, c_claim_bad, prf, tr_bad, b"lin")
    assert not ok_bad


def test_quadratic_zk_sumcheck_completeness_and_forgery_rejection() -> None:
    z = [4, 7, 12, 3, 9, 15, 2, 11]
    c2, c1 = 2, 5
    c_z, r_z = Pedersen.commit_vector(z)
    r_a = [random_scalar() for _ in range(3)]
    eq_a = eq_evals(r_a)
    claim = sum(eq_a[i] * (c2 * z[i] * z[i] + c1 * z[i]) for i in range(8)) % N
    r_claim = random_scalar()
    c_claim = Pedersen.commit(claim, r_claim)

    tr_p = Transcript()
    prf, r_p = prove_quadratic_sumcheck(r_a, c2, c1, z, r_z, c_claim, claim, r_claim, tr_p, b"quad")
    tr_v = Transcript()
    ok, r_v = verify_quadratic_sumcheck(r_a, c2, c1, c_z, c_claim, prf, tr_v, b"quad")
    assert ok
    assert r_p == r_v

    # Forged activation claim must be rejected
    c_claim_bad = Pedersen.commit((claim + 7) % N, r_claim)
    tr_bad = Transcript()
    ok_bad, _ = verify_quadratic_sumcheck(r_a, c2, c1, c_z, c_claim_bad, prf, tr_bad, b"quad")
    assert not ok_bad
