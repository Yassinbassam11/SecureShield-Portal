"""ElGamal encryption, signatures, key exchange, and certificate signing."""

from __future__ import annotations

import random
from dataclasses import dataclass

from src.asymmetric.modular_arithmetic import gcd, mod_inverse, mod_pow
from src.asymmetric.primality import find_safe_prime_generator, generate_safe_prime
from src.utils import simple_hash


@dataclass(frozen=True)
class ElGamalPublicKey:
    p: int
    g: int
    y: int


@dataclass(frozen=True)
class ElGamalPrivateKey:
    p: int
    g: int
    x: int


@dataclass(frozen=True)
class ElGamalKeyPair:
    public: ElGamalPublicKey
    private: ElGamalPrivateKey


def generate_keypair(bits: int = 256) -> ElGamalKeyPair:
    p, q = generate_safe_prime(bits)
    g = find_safe_prime_generator(p, q)
    x = random.randrange(2, p - 2)
    y = mod_pow(g, x, p)
    return ElGamalKeyPair(ElGamalPublicKey(p, g, y), ElGamalPrivateKey(p, g, x))


def encrypt_int(message: int, public: ElGamalPublicKey, k: int | None = None) -> tuple[int, int]:
    if not 0 <= message < public.p:
        raise ValueError("message integer must be smaller than p")
    k = k or random.randrange(2, public.p - 2)
    c1 = mod_pow(public.g, k, public.p)
    shared = mod_pow(public.y, k, public.p)
    c2 = (message * shared) % public.p
    return c1, c2


def decrypt_int(ciphertext: tuple[int, int], private: ElGamalPrivateKey) -> int:
    c1, c2 = ciphertext
    shared = mod_pow(c1, private.x, private.p)
    return (c2 * mod_inverse(shared, private.p)) % private.p


def encrypt_bytes(data: bytes, public: ElGamalPublicKey) -> list[tuple[int, int]]:
    block_size = max(1, (public.p.bit_length() - 1) // 8)
    return [encrypt_int(int.from_bytes(data[i : i + block_size], "big"), public) for i in range(0, len(data), block_size)]


def decrypt_bytes(blocks: list[tuple[int, int]], private: ElGamalPrivateKey, expected_length: int) -> bytes:
    block_size = max(1, (private.p.bit_length() - 1) // 8)
    out = bytearray()
    for c in blocks:
        out.extend(decrypt_int(c, private).to_bytes(block_size, "big"))
    return bytes(out)[-expected_length:]


def sign(message: bytes, private: ElGamalPrivateKey, k: int | None = None) -> tuple[int, int]:
    h = simple_hash(message, private.p - 1)
    while True:
        nonce = k or random.randrange(2, private.p - 2)
        if gcd(nonce, private.p - 1) == 1:
            break
        if k is not None:
            raise ValueError("provided k is not invertible modulo p-1")
    r = mod_pow(private.g, nonce, private.p)
    s = ((h - private.x * r) * mod_inverse(nonce, private.p - 1)) % (private.p - 1)
    return r, s


def verify(message: bytes, signature: tuple[int, int], public: ElGamalPublicKey) -> bool:
    r, s = signature
    if not 0 < r < public.p:
        return False
    h = simple_hash(message, public.p - 1)
    left = mod_pow(public.g, h, public.p)
    right = (mod_pow(public.y, r, public.p) * mod_pow(r, s, public.p)) % public.p
    return left == right


def shared_secret(peer_public: ElGamalPublicKey, own_private: ElGamalPrivateKey) -> int:
    if peer_public.p != own_private.p or peer_public.g != own_private.g:
        raise ValueError("ElGamal parameters must match")
    return mod_pow(peer_public.y, own_private.x, own_private.p)


def small_number_example() -> dict[str, int | tuple[int, int]]:
    p, g, x, k, m = 467, 2, 127, 53, 123
    y = mod_pow(g, x, p)
    public = ElGamalPublicKey(p, g, y)
    private = ElGamalPrivateKey(p, g, x)
    ciphertext = encrypt_int(m, public, k=k)
    return {"p": p, "g": g, "x": x, "y": y, "k": k, "m": m, "ciphertext": ciphertext, "decrypted": decrypt_int(ciphertext, private)}
