"""Prime generation and primitive root discovery from scratch."""

from __future__ import annotations

import random

from src.asymmetric.modular_arithmetic import mod_pow


def is_probable_prime(n: int, rounds: int = 16) -> bool:
    """Miller-Rabin primality test implemented manually."""
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    if n in small_primes:
        return True
    if any(n % p == 0 for p in small_primes):
        return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = random.randrange(2, n - 2)
        x = mod_pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int = 256) -> int:
    if bits < 16:
        raise ValueError("use at least 16 bits for generated primes")
    while True:
        candidate = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def generate_safe_prime(bits: int = 256) -> tuple[int, int]:
    """Generate p = 2q + 1 where p and q are prime."""
    if bits < 16:
        raise ValueError("use at least 16 bits for generated safe primes")
    while True:
        q = generate_prime(bits - 1)
        p = 2 * q + 1
        if p.bit_length() == bits and is_probable_prime(p):
            return p, q


def find_safe_prime_generator(p: int, q: int) -> int:
    """Find a generator modulo safe prime p=2q+1."""
    for g in range(2, p - 1):
        if mod_pow(g, 2, p) != 1 and mod_pow(g, q, p) != 1:
            return g
    raise ValueError("no generator found for safe prime")


def prime_factors(n: int) -> list[int]:
    factors = []
    d = 2
    while d * d <= n:
        if n % d == 0:
            factors.append(d)
            while n % d == 0:
                n //= d
        d += 1 if d == 2 else 2
    if n > 1:
        factors.append(n)
    return factors


def find_primitive_root(p: int) -> int:
    """Find a generator for the multiplicative group modulo prime p."""
    if not is_probable_prime(p):
        raise ValueError("primitive root search requires a prime modulus")
    factors = prime_factors(p - 1)
    for g in range(2, p):
        if all(mod_pow(g, (p - 1) // q, p) != 1 for q in factors):
            return g
    raise ValueError("no primitive root found")
