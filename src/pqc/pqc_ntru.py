"""Toy NTRU-style lattice authentication module.

This is a deliberately small educational construction.  It demonstrates
polynomial arithmetic modulo x^N - 1 and a challenge-response authentication
flow inspired by lattice cryptography.  It is not parameterized or hardened for
real security.
"""

from __future__ import annotations

import random
from dataclasses import dataclass


N = 11
Q = 32
P = 3


def poly_add(a: list[int], b: list[int], mod: int) -> list[int]:
    return [(x + y) % mod for x, y in zip(a, b)]


def poly_sub(a: list[int], b: list[int], mod: int) -> list[int]:
    return [(x - y) % mod for x, y in zip(a, b)]


def poly_mul(a: list[int], b: list[int], mod: int) -> list[int]:
    """Cyclic convolution modulo x^N - 1."""
    out = [0] * N
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[(i + j) % N] = (out[(i + j) % N] + x * y) % mod
    return out


def balanced(poly: list[int], mod: int) -> list[int]:
    half = mod // 2
    return [x - mod if x > half else x for x in poly]


def random_small_poly(weight: int = 4) -> list[int]:
    coeffs = [0] * N
    positions = random.sample(range(N), weight)
    for idx, pos in enumerate(positions):
        coeffs[pos] = 1 if idx % 2 == 0 else -1
    return [c % Q for c in coeffs]


@dataclass
class ToyNTRUKeyPair:
    private_f: list[int]
    private_g: list[int]
    public_h: list[int]


def keygen() -> ToyNTRUKeyPair:
    """Generate toy keys using f=1+pF so f is easy to invert educationally."""
    F = random_small_poly()
    g = random_small_poly()
    f = [0] * N
    f[0] = 1
    f = poly_add(f, [(P * c) % Q for c in F], Q)
    # Educational simplification: approximate inverse by f_inv ~= 1 - pF.
    f_inv = [0] * N
    f_inv[0] = 1
    f_inv = poly_sub(f_inv, [(P * c) % Q for c in F], Q)
    h = poly_mul(f_inv, g, Q)
    return ToyNTRUKeyPair(f, g, h)


def authenticate(public_h: list[int], private_f: list[int]) -> dict[str, list[int] | bool]:
    challenge = random_small_poly()
    response = poly_mul(private_f, challenge, Q)
    projected = poly_mul(public_h, response, Q)
    norm = sum(abs(x) for x in balanced(projected, Q))
    accepted = norm < N * 8
    return {"challenge": challenge, "response": response, "projected": projected, "accepted": accepted}


def toy_example() -> dict[str, list[int]]:
    a = [1, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0]
    b = [2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]
    return {"a": a, "b": b, "a_times_b_mod_32": poly_mul(a, b, 32)}

