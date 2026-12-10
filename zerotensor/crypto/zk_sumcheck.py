"""
Libra-style Zero-Knowledge Sumcheck Protocol over secp256k1 scalar field F_n.

Supports:
1. Linear Inner-Product ZK-Sumcheck (degree d = 2):
   Proves H = sum_{b in {0,1}^v} W_pub(b) * X_priv(b)
   where X_priv is hidden under element-wise Pedersen commitments C_x, and H is hidden
   under a Pedersen commitment C_out (or public value with blinding = 0).

2. Quadratic Nonlinear Activation ZK-Sumcheck (degree d = 3):
   Proves H = sum_{b in {0,1}^v} eq(r_a, b) * (c2 * Z_priv(b)^2 + c1 * Z_priv(b))
   where Z_priv is hidden under C_z and H is hidden under C_a_eval - c0*G, linked at
   the final evaluation point via the Okamoto Square Sigma Protocol!

ZERO INFORMATION LEAKAGE:
- Random separable blinding polynomial G(X_0..X_{v-1}) = g0 + sum_{j,t} g_{j,t} X_j^t
  has Pedersen-committed coefficients C_{g0}, C_{g_{j,t}}.
- Every sent masked scalar (H_star and round polynomial coefficients) is uniformly masked
  by fresh independent random coefficients of G.
- Final evaluation check uses homomorphic Pedersen combination + Schnorr zero-opening
  (and Okamoto square proof for degree-3 activation), NEVER revealing private evaluations.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from zerotensor.crypto.field import (
    N,
    eq_evals,
    eq_point,
    eval_mle,
    eval_poly,
    interpolate_univariate_012,
    interpolate_univariate_0123,
    random_scalar,
)
from zerotensor.crypto.pedersen import (
    OkamotoSquareProof,
    Pedersen,
    Point,
    SchnorrZeroProof,
    prove_square,
    prove_zero_opening,
    verify_square,
    verify_zero_opening,
)
from zerotensor.crypto.transcript import Transcript


@dataclass(frozen=True)
class BlindingPoly:
    """Separable random blinding polynomial G(X_0..X_{v-1}) = g0 + sum_{j,t=1..d} g_{j,t} X_j^t."""

    v: int
    degree: int
    g0: int
    r_g0: int
    coeffs: list[list[int]]  # shape [v][degree] for t = 1..degree
    blindings: list[list[int]]  # shape [v][degree]

    @classmethod
    def sample(cls, v: int, degree: int) -> BlindingPoly:
        g0 = random_scalar()
        r_g0 = random_scalar()
        coeffs = [[random_scalar() for _ in range(degree)] for _ in range(v)]
        blindings = [[random_scalar() for _ in range(degree)] for _ in range(v)]
        return cls(v=v, degree=degree, g0=g0, r_g0=r_g0, coeffs=coeffs, blindings=blindings)

    def commit(self) -> tuple[str, list[list[str]]]:
        c_g0 = Pedersen.commit(self.g0, self.r_g0).to_hex()
        c_coeffs = [
            [Pedersen.commit(self.coeffs[j][t], self.blindings[j][t]).to_hex() for t in range(self.degree)]
            for j in range(self.v)
        ]
        return c_g0, c_coeffs

    def boolean_sum_and_blinding(self) -> tuple[int, int]:
        """Return (H_G, r_{H_G}) where H_G = 2^v * g0 + 2^{v-1} * sum_{j,t} g_{j,t}."""
        pow_v = pow(2, self.v, N)
        pow_vm1 = pow(2, self.v - 1, N) if self.v >= 1 else 0
        sum_g = 0
        sum_r = 0
        for j in range(self.v):
            for t in range(self.degree):
                sum_g = (sum_g + self.coeffs[j][t]) % N
                sum_r = (sum_r + self.blindings[j][t]) % N
        h_g = (pow_v * self.g0 + pow_vm1 * sum_g) % N
        r_hg = (pow_v * self.r_g0 + pow_vm1 * sum_r) % N
        return h_g, r_hg

    def eval_and_blinding(self, r: Sequence[int]) -> tuple[int, int]:
        """Return (G(r), r_{G(r)}) at evaluation point r."""
        val = self.g0 % N
        bl = self.r_g0 % N
        for j, rj in enumerate(r):
            p = 1
            for t in range(self.degree):
                p = (p * rj) % N
                val = (val + self.coeffs[j][t] * p) % N
                bl = (bl + self.blindings[j][t] * p) % N
        return val, bl

    def round_poly(self, j: int, prefix_r: Sequence[int]) -> list[int]:
        """
        Compute univariate polynomial g_j(X_j) = sum_{b_{j+1..v-1}} G(r_0..r_{j-1}, X_j, b_{j+1..v-1}).
        Returns coefficients [c_0, c_1, ..., c_d].
        """
        # Prefix contribution from g0 and m < j
        p_prev = self.g0 % N
        for m in range(j):
            p = 1
            rm = prefix_r[m] % N
            for t in range(self.degree):
                p = (p * rm) % N
                p_prev = (p_prev + self.coeffs[m][t] * p) % N

        # Suffix sum from m > j
        rem_vars = self.v - 1 - j
        k_rem = pow(2, rem_vars, N)
        if rem_vars > 0:
            s_rem = 0
            for m in range(j + 1, self.v):
                for t in range(self.degree):
                    s_rem = (s_rem + self.coeffs[m][t]) % N
            half_k = pow(2, rem_vars - 1, N)
            c0 = (k_rem * p_prev + half_k * s_rem) % N
        else:
            c0 = p_prev

        out = [c0]
        for t in range(self.degree):
            out.append((k_rem * self.coeffs[j][t]) % N)
        return out


def _commit_hg_from_pts(c_g0: Point, c_coeffs: Sequence[Sequence[Point]], v: int) -> Point:
    pow_v = pow(2, v, N)
    pow_vm1 = pow(2, v - 1, N) if v >= 1 else 0
    acc = c_g0.mul(pow_v)
    if v >= 1:
        flat_pts = [pt for row in c_coeffs for pt in row]
        sum_c = Pedersen.sum_points(flat_pts)
        acc = acc.add(sum_c.mul(pow_vm1))
    return acc


def _commit_gr_from_pts(
    c_g0: Point, c_coeffs: Sequence[Sequence[Point]], r: Sequence[int]
) -> Point:
    points = [c_g0]
    scalars = [1]
    for j, rj in enumerate(r):
        p = 1
        for pt in c_coeffs[j]:
            p = (p * rj) % N
            points.append(pt)
            scalars.append(p)
    return Pedersen.linear_combine(points, scalars)


@dataclass(frozen=True)
class SumcheckProof:
    """Serializable Libra ZK-Sumcheck proof (supports both degree-2 linear & degree-3 quadratic)."""

    degree: int
    v: int
    c_g0_hex: str
    c_g_coeffs_hex: list[list[str]]
    h_star: int
    init_proof: SchnorrZeroProof
    round_polys: list[list[int]]
    final_proof: SchnorrZeroProof
    # Optional fields used only for degree-3 quadratic activation gate
    c_sq_hex: str | None = None
    square_proof: OkamotoSquareProof | None = None

    def to_dict(self) -> dict[str, object]:
        d: dict[str, object] = {
            "deg": self.degree,
            "v": self.v,
            "cg0": self.c_g0_hex,
            "cg": self.c_g_coeffs_hex,
            "hs": hex(self.h_star),
            "ip": self.init_proof.to_dict(),
            "rp": [[hex(c) for c in poly] for poly in self.round_polys],
            "fp": self.final_proof.to_dict(),
        }
        if self.c_sq_hex is not None and self.square_proof is not None:
            d["csq"] = self.c_sq_hex
            d["sqp"] = self.square_proof.to_dict()
        return d

    @classmethod
    def from_dict(cls, d: dict[str, object]) -> SumcheckProof:
        c_sq_hex = str(d["csq"]) if "csq" in d and d["csq"] is not None else None
        sqp_raw = d.get("sqp")
        square_proof = (
            OkamotoSquareProof.from_dict(sqp_raw)  # type: ignore[arg-type]
            if isinstance(sqp_raw, dict)
            else None
        )
        return cls(
            degree=int(d["deg"]),  # type: ignore[arg-type]
            v=int(d["v"]),  # type: ignore[arg-type]
            c_g0_hex=str(d["cg0"]),
            c_g_coeffs_hex=[[str(x) for x in row] for row in d["cg"]],  # type: ignore[union-attr]
            h_star=int(str(d["hs"]), 16),
            init_proof=SchnorrZeroProof.from_dict(d["ip"]),  # type: ignore[arg-type]
            round_polys=[[int(str(c), 16) for c in poly] for poly in d["rp"]],  # type: ignore[union-attr]
            final_proof=SchnorrZeroProof.from_dict(d["fp"]),  # type: ignore[arg-type]
            c_sq_hex=c_sq_hex,
            square_proof=square_proof,
        )


def prove_linear_sumcheck(
    w_pub: Sequence[int],
    x_priv: Sequence[int],
    x_blindings: Sequence[int],
    c_claim: Point,
    claim_val: int,
    claim_blinding: int,
    transcript: Transcript,
    label: bytes,
) -> tuple[SumcheckProof, list[int]]:
    """
    ZK-Sumcheck proving:
      claim_val == sum_{b in {0,1}^v} w_pub[b] * x_priv[b]
    linked to Pedersen commitment `c_claim = claim_val*G + claim_blinding*H`
    and element-wise Pedersen commitments of `x_priv`.
    """
    n_len = len(w_pub)
    if n_len != len(x_priv) or n_len != len(x_blindings) or (n_len & (n_len - 1)) != 0 or n_len < 2:
        raise ValueError("Linear sumcheck inputs must have equal power-of-2 length >= 2")
    v = n_len.bit_length() - 1

    # Strong Fiat-Shamir: bind statement commitment before blinding challenge
    transcript.append_point(label + b":c_claim", c_claim.to_bytes())

    # 1. Sample and commit blinding polynomial G (degree 2)
    g_poly = BlindingPoly.sample(v=v, degree=2)
    c_g0_hex, c_g_coeffs_hex = g_poly.commit()
    transcript.append_point(label + b":cg0", bytes.fromhex(c_g0_hex))
    for j in range(v):
        for t in range(2):
            transcript.append_point(label + f":cg:{j}:{t}".encode(), bytes.fromhex(c_g_coeffs_hex[j][t]))

    # 2. Draw Fiat-Shamir blinding challenge alpha
    alpha = transcript.challenge_scalar(label + b":alpha")

    # 3. Masked total sum H* = claim_val + alpha * H_G
    h_g, r_hg = g_poly.boolean_sum_and_blinding()
    h_star = (claim_val + alpha * h_g) % N
    transcript.append_scalar(label + b":h_star", h_star)

    # 4. Schnorr zero-opening proving C_claim + alpha*C_{H_G} - H_star*G == r_init * H
    c_hg = Pedersen.commit(h_g, r_hg)
    c_init_diff = c_claim.add(c_hg.mul(alpha)).sub(Pedersen.mul_g(h_star))
    r_init = (claim_blinding + alpha * r_hg) % N
    init_proof = prove_zero_opening(c_init_diff, r_init, transcript, label + b":init")

    # 5. Sumcheck rounds (MSB-first folding)
    w_tbl = [int(a) % N for a in w_pub]
    x_tbl = [int(a) % N for a in x_priv]
    r_challenges: list[int] = []
    round_polys: list[list[int]] = []

    for j in range(v):
        half = len(w_tbl) >> 1
        # Evaluate f_j(X) = sum_{i < half} w(X, i) * x(X, i) at X in {0, 1, 2}
        y0 = 0
        y1 = 0
        y2 = 0
        for i in range(half):
            w0, w1 = w_tbl[i], w_tbl[i + half]
            x0, x1 = x_tbl[i], x_tbl[i + half]
            y0 = (y0 + w0 * x0) % N
            y1 = (y1 + w1 * x1) % N
            w2 = (2 * w1 - w0) % N
            x2 = (2 * x1 - x0) % N
            y2 = (y2 + w2 * x2) % N

        f_coeffs = interpolate_univariate_012(y0, y1, y2)
        g_coeffs = g_poly.round_poly(j, r_challenges)
        s_star = [(f_coeffs[k] + alpha * g_coeffs[k]) % N for k in range(3)]
        round_polys.append(s_star)

        transcript.append_scalars(label + f":round:{j}".encode(), s_star)
        rj = transcript.challenge_scalar(label + f":r:{j}".encode())
        r_challenges.append(rj)

        # Fold tables with MSB challenge rj
        nxt_w = [0] * half
        nxt_x = [0] * half
        for i in range(half):
            w0, w1 = w_tbl[i], w_tbl[i + half]
            x0, x1 = x_tbl[i], x_tbl[i + half]
            nxt_w[i] = (w0 + rj * (w1 - w0)) % N
            nxt_x[i] = (x0 + rj * (x1 - x0)) % N
        w_tbl = nxt_w
        x_tbl = nxt_x

    # 6. Final evaluation opening at r_challenges:
    #    s_final == w_eval * x_eval + alpha * G(r)
    w_eval = w_tbl[0]
    x_eval = x_tbl[0]
    eq_r = eq_evals(r_challenges)
    r_x_eval = 0
    for eq_i, rx_i in zip(eq_r, x_blindings):
        r_x_eval = (r_x_eval + eq_i * rx_i) % N

    g_r, r_gr = g_poly.eval_and_blinding(r_challenges)
    final_claim = eval_poly(round_polys[-1], r_challenges[-1])

    c_x_eval = Pedersen.commit(x_eval, r_x_eval)
    c_gr = Pedersen.commit(g_r, r_gr)
    c_final_diff = c_x_eval.mul(w_eval).add(c_gr.mul(alpha)).sub(Pedersen.mul_g(final_claim))
    r_final = (w_eval * r_x_eval + alpha * r_gr) % N
    final_proof = prove_zero_opening(c_final_diff, r_final, transcript, label + b":final")

    proof = SumcheckProof(
        degree=2,
        v=v,
        c_g0_hex=c_g0_hex,
        c_g_coeffs_hex=c_g_coeffs_hex,
        h_star=h_star,
        init_proof=init_proof,
        round_polys=round_polys,
        final_proof=final_proof,
    )
    return proof, r_challenges


def verify_linear_sumcheck_with_eval(
    w_pub: Sequence[int],
    c_x_vec: Sequence[Point],
    c_claim: Point,
    proof: SumcheckProof,
    transcript: Transcript,
    label: bytes,
) -> tuple[bool, list[int], Point | None]:
    """
    Verify linear inner-product ZK-Sumcheck deterministically in O(v) rounds + O(n) MLE eval.
    Returns `(valid, r_challenges, c_x_eval)` so downstream GKR layers can reuse `c_x_eval`
    directly without recomputing a redundant MSM!
    """
    n_len = len(w_pub)
    if n_len != len(c_x_vec) or (n_len & (n_len - 1)) != 0 or n_len < 2:
        return False, [], None
    v = n_len.bit_length() - 1
    if proof.degree != 2 or proof.v != v:
        return False, [], None
    if len(proof.c_g_coeffs_hex) != v or any(len(row) != 2 for row in proof.c_g_coeffs_hex):
        return False, [], None
    if len(proof.round_polys) != v or any(len(p) != 3 for p in proof.round_polys):
        return False, [], None
    if not (0 <= proof.h_star < N):
        return False, [], None

    transcript.append_point(label + b":c_claim", c_claim.to_bytes())

    try:
        c_g0 = Point.from_hex(proof.c_g0_hex)
        c_g_pts = [[Point.from_hex(proof.c_g_coeffs_hex[j][t]) for t in range(2)] for j in range(v)]
    except Exception:
        return False, [], None

    transcript.append_point(label + b":cg0", c_g0.to_bytes())
    for j in range(v):
        for t in range(2):
            transcript.append_point(label + f":cg:{j}:{t}".encode(), c_g_pts[j][t].to_bytes())

    alpha = transcript.challenge_scalar(label + b":alpha")
    transcript.append_scalar(label + b":h_star", proof.h_star)

    c_hg = _commit_hg_from_pts(c_g0, c_g_pts, v)
    c_init_diff = c_claim.add(c_hg.mul(alpha)).sub(Pedersen.mul_g(proof.h_star))
    if not verify_zero_opening(c_init_diff, proof.init_proof, transcript, label + b":init"):
        return False, [], None

    # Sumcheck round checks
    expected_claim = proof.h_star
    r_challenges: list[int] = []
    for j, poly in enumerate(proof.round_polys):
        if any(not (0 <= c < N) for c in poly):
            return False, [], None
        val0 = eval_poly(poly, 0)
        val1 = eval_poly(poly, 1)
        if (val0 + val1) % N != expected_claim:
            return False, [], None
        transcript.append_scalars(label + f":round:{j}".encode(), poly)
        rj = transcript.challenge_scalar(label + f":r:{j}".encode())
        r_challenges.append(rj)
        expected_claim = eval_poly(poly, rj)

    # Final Pedersen homomorphic check (single CFFI batched MSM)
    w_eval = eval_mle(w_pub, r_challenges)
    eq_r = eq_evals(r_challenges)
    c_x_eval = Pedersen.linear_combine(c_x_vec, eq_r)
    c_gr = _commit_gr_from_pts(c_g0, c_g_pts, r_challenges)
    c_final_diff = c_x_eval.mul(w_eval).add(c_gr.mul(alpha)).sub(Pedersen.mul_g(expected_claim))
    ok = verify_zero_opening(c_final_diff, proof.final_proof, transcript, label + b":final")
    return ok, r_challenges, (c_x_eval if ok else None)


def verify_linear_sumcheck(
    w_pub: Sequence[int],
    c_x_vec: Sequence[Point],
    c_claim: Point,
    proof: SumcheckProof,
    transcript: Transcript,
    label: bytes,
) -> tuple[bool, list[int]]:
    """Verify linear inner-product ZK-Sumcheck deterministically in O(v) rounds + O(n) MLE eval."""
    ok, r_challenges, _ = verify_linear_sumcheck_with_eval(
        w_pub, c_x_vec, c_claim, proof, transcript, label
    )
    return ok, r_challenges


def prove_quadratic_sumcheck(
    r_a: Sequence[int],
    c2: int,
    c1: int,
    z_priv: Sequence[int],
    z_blindings: Sequence[int],
    c_claim: Point,
    claim_val: int,
    claim_blinding: int,
    transcript: Transcript,
    label: bytes,
) -> tuple[SumcheckProof, list[int]]:
    """
    Degree-3 ZK-Sumcheck proving quadratic activation gate:
      claim_val == sum_{b in {0,1}^v} eq(r_a, b) * (c2 * z_priv[b]^2 + c1 * z_priv[b])
    with Okamoto Square Sigma Protocol linking C_{z~(r)} to C_{z~(r)^2} in zero-knowledge!
    """
    n_len = len(z_priv)
    if n_len != len(z_blindings) or (n_len & (n_len - 1)) != 0 or n_len < 2:
        raise ValueError("Quadratic sumcheck inputs must have equal power-of-2 length >= 2")
    v = n_len.bit_length() - 1
    if len(r_a) != v:
        raise ValueError("r_a length mismatch")

    c2_m = c2 % N
    c1_m = c1 % N

    # Strong Fiat-Shamir: bind statement commitment and public activation parameters
    transcript.append_point(label + b":c_claim", c_claim.to_bytes())
    transcript.append_scalars(label + b":r_a", r_a)
    transcript.append_scalars(label + b":act_c", (c2_m, c1_m))

    # 1. Sample and commit degree-3 blinding polynomial G
    g_poly = BlindingPoly.sample(v=v, degree=3)
    c_g0_hex, c_g_coeffs_hex = g_poly.commit()
    transcript.append_point(label + b":cg0", bytes.fromhex(c_g0_hex))
    for j in range(v):
        for t in range(3):
            transcript.append_point(label + f":cg:{j}:{t}".encode(), bytes.fromhex(c_g_coeffs_hex[j][t]))

    alpha = transcript.challenge_scalar(label + b":alpha")

    # 2. Masked initial sum
    h_g, r_hg = g_poly.boolean_sum_and_blinding()
    h_star = (claim_val + alpha * h_g) % N
    transcript.append_scalar(label + b":h_star", h_star)

    c_hg = Pedersen.commit(h_g, r_hg)
    c_init_diff = c_claim.add(c_hg.mul(alpha)).sub(Pedersen.mul_g(h_star))
    r_init = (claim_blinding + alpha * r_hg) % N
    init_proof = prove_zero_opening(c_init_diff, r_init, transcript, label + b":init")

    # 3. Degree-3 sumcheck rounds (evaluate at X in {0, 1, 2, 3})
    eq_tbl = eq_evals(r_a)
    z_tbl = [int(a) % N for a in z_priv]
    r_challenges: list[int] = []
    round_polys: list[list[int]] = []

    for j in range(v):
        half = len(z_tbl) >> 1
        y0 = y1 = y2 = y3 = 0
        for i in range(half):
            e0, e1 = eq_tbl[i], eq_tbl[i + half]
            z0, z1 = z_tbl[i], z_tbl[i + half]
            y0 = (y0 + e0 * (c2_m * z0 * z0 + c1_m * z0)) % N
            y1 = (y1 + e1 * (c2_m * z1 * z1 + c1_m * z1)) % N

            de = (e1 - e0) % N
            dz = (z1 - z0) % N
            e2 = (e1 + de) % N
            z2 = (z1 + dz) % N
            y2 = (y2 + e2 * (c2_m * z2 * z2 + c1_m * z2)) % N

            e3 = (e2 + de) % N
            z3 = (z2 + dz) % N
            y3 = (y3 + e3 * (c2_m * z3 * z3 + c1_m * z3)) % N

        f_coeffs = interpolate_univariate_0123(y0, y1, y2, y3)
        g_coeffs = g_poly.round_poly(j, r_challenges)
        s_star = [(f_coeffs[k] + alpha * g_coeffs[k]) % N for k in range(4)]
        round_polys.append(s_star)

        transcript.append_scalars(label + f":round:{j}".encode(), s_star)
        rj = transcript.challenge_scalar(label + f":r:{j}".encode())
        r_challenges.append(rj)

        nxt_e = [0] * half
        nxt_z = [0] * half
        for i in range(half):
            e0, e1 = eq_tbl[i], eq_tbl[i + half]
            z0, z1 = z_tbl[i], z_tbl[i + half]
            nxt_e[i] = (e0 + rj * (e1 - e0)) % N
            nxt_z[i] = (z0 + rj * (z1 - z0)) % N
        eq_tbl = nxt_e
        z_tbl = nxt_z

    # 4. Final Okamoto Square proof + Schnorr linear link
    eq_eval = eq_tbl[0]
    z_eval = z_tbl[0]
    eq_r = eq_evals(r_challenges)
    r_z_eval = 0
    for eq_i, rz_i in zip(eq_r, z_blindings):
        r_z_eval = (r_z_eval + eq_i * rz_i) % N

    c_z_eval = Pedersen.commit(z_eval, r_z_eval)
    z_sq = (z_eval * z_eval) % N
    r_sq = random_scalar()
    c_sq = Pedersen.commit(z_sq, r_sq)

    sq_proof = prove_square(
        c_z=c_z_eval,
        c_sq=c_sq,
        z=z_eval,
        r_z=r_z_eval,
        r_sq=r_sq,
        transcript=transcript,
        label=label + b":sq",
    )

    g_r, r_gr = g_poly.eval_and_blinding(r_challenges)
    c_gr = Pedersen.commit(g_r, r_gr)
    final_claim = eval_poly(round_polys[-1], r_challenges[-1])

    w2 = (eq_eval * c2_m) % N
    w1 = (eq_eval * c1_m) % N
    c_final_diff = (
        c_sq.mul(w2)
        .add(c_z_eval.mul(w1))
        .add(c_gr.mul(alpha))
        .sub(Pedersen.mul_g(final_claim))
    )
    r_final = (w2 * r_sq + w1 * r_z_eval + alpha * r_gr) % N
    final_proof = prove_zero_opening(c_final_diff, r_final, transcript, label + b":final")

    proof = SumcheckProof(
        degree=3,
        v=v,
        c_g0_hex=c_g0_hex,
        c_g_coeffs_hex=c_g_coeffs_hex,
        h_star=h_star,
        init_proof=init_proof,
        round_polys=round_polys,
        final_proof=final_proof,
        c_sq_hex=c_sq.to_hex(),
        square_proof=sq_proof,
    )
    return proof, r_challenges


def verify_quadratic_sumcheck_with_eval(
    r_a: Sequence[int],
    c2: int,
    c1: int,
    c_z_vec: Sequence[Point],
    c_claim: Point,
    proof: SumcheckProof,
    transcript: Transcript,
    label: bytes,
) -> tuple[bool, list[int], Point | None]:
    """
    Verify degree-3 quadratic activation ZK-Sumcheck + Okamoto Square proof.
    Returns `(valid, r_challenges, c_z_eval)` so downstream GKR Layer-1 verification
    reuses `c_z_eval` without a redundant MSM!
    """
    n_len = len(c_z_vec)
    if (n_len & (n_len - 1)) != 0 or n_len < 2:
        return False, [], None
    v = n_len.bit_length() - 1
    if len(r_a) != v:
        return False, [], None
    if proof.degree != 3 or proof.v != v:
        return False, [], None
    if proof.c_sq_hex is None or proof.square_proof is None:
        return False, [], None
    if len(proof.c_g_coeffs_hex) != v or any(len(row) != 3 for row in proof.c_g_coeffs_hex):
        return False, [], None
    if len(proof.round_polys) != v or any(len(p) != 4 for p in proof.round_polys):
        return False, [], None
    if not (0 <= proof.h_star < N):
        return False, [], None

    transcript.append_point(label + b":c_claim", c_claim.to_bytes())
    transcript.append_scalars(label + b":r_a", r_a)
    transcript.append_scalars(label + b":act_c", (c2 % N, c1 % N))

    try:
        c_g0 = Point.from_hex(proof.c_g0_hex)
        c_g_pts = [[Point.from_hex(proof.c_g_coeffs_hex[j][t]) for t in range(3)] for j in range(v)]
    except Exception:
        return False, [], None

    transcript.append_point(label + b":cg0", c_g0.to_bytes())
    for j in range(v):
        for t in range(3):
            transcript.append_point(label + f":cg:{j}:{t}".encode(), c_g_pts[j][t].to_bytes())

    alpha = transcript.challenge_scalar(label + b":alpha")
    transcript.append_scalar(label + b":h_star", proof.h_star)

    c_hg = _commit_hg_from_pts(c_g0, c_g_pts, v)
    c_init_diff = c_claim.add(c_hg.mul(alpha)).sub(Pedersen.mul_g(proof.h_star))
    if not verify_zero_opening(c_init_diff, proof.init_proof, transcript, label + b":init"):
        return False, [], None

    expected_claim = proof.h_star
    r_challenges: list[int] = []
    for j, poly in enumerate(proof.round_polys):
        if any(not (0 <= c < N) for c in poly):
            return False, [], None
        if (eval_poly(poly, 0) + eval_poly(poly, 1)) % N != expected_claim:
            return False, [], None
        transcript.append_scalars(label + f":round:{j}".encode(), poly)
        rj = transcript.challenge_scalar(label + f":r:{j}".encode())
        r_challenges.append(rj)
        expected_claim = eval_poly(poly, rj)

    eq_eval = eq_point(r_a, r_challenges)
    eq_r = eq_evals(r_challenges)
    c_z_eval = Pedersen.linear_combine(c_z_vec, eq_r)
    try:
        c_sq = Point.from_hex(proof.c_sq_hex)
    except Exception:
        return False, [], None
    c_gr = _commit_gr_from_pts(c_g0, c_g_pts, r_challenges)

    if not verify_square(c_z_eval, c_sq, proof.square_proof, transcript, label + b":sq"):
        return False, [], None

    w2 = (eq_eval * (c2 % N)) % N
    w1 = (eq_eval * (c1 % N)) % N
    c_final_diff = (
        c_sq.mul(w2)
        .add(c_z_eval.mul(w1))
        .add(c_gr.mul(alpha))
        .sub(Pedersen.mul_g(expected_claim))
    )
    ok = verify_zero_opening(c_final_diff, proof.final_proof, transcript, label + b":final")
    return ok, r_challenges, (c_z_eval if ok else None)


def verify_quadratic_sumcheck(
    r_a: Sequence[int],
    c2: int,
    c1: int,
    c_z_vec: Sequence[Point],
    c_claim: Point,
    proof: SumcheckProof,
    transcript: Transcript,
    label: bytes,
) -> tuple[bool, list[int]]:
    """Verify degree-3 quadratic activation ZK-Sumcheck + Okamoto Square proof."""
    ok, r_challenges, _ = verify_quadratic_sumcheck_with_eval(
        r_a, c2, c1, c_z_vec, c_claim, proof, transcript, label
    )
    return ok, r_challenges
