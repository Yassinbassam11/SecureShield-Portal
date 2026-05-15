"""Functional tests for core cryptographic modules."""

from __future__ import annotations

from src.asymmetric.elgamal import decrypt_int, encrypt_int, generate_keypair, sign, verify
from src.pqc.pqc_ntru import authenticate, keygen, poly_mul
from src.symmetric.blowfish import Blowfish
from src.symmetric.chacha20 import ChaCha20


def test_chacha20_roundtrip() -> None:
    key = bytes(range(32))
    nonce = bytes(range(12))
    message = b"ChaCha20 protects data in transit."
    ciphertext = ChaCha20(key, nonce).encrypt(message)
    assert ciphertext != message
    assert ChaCha20(key, nonce).decrypt(ciphertext) == message


def test_blowfish_roundtrip() -> None:
    cipher = Blowfish(b"student demo key")
    iv = b"12345678"
    message = b"Blowfish protects files at rest."
    ciphertext = cipher.encrypt_cbc(message, iv)
    assert ciphertext != message
    assert cipher.decrypt_cbc(ciphertext, iv) == message


def test_elgamal_encrypt_sign() -> None:
    kp = generate_keypair(64)
    ciphertext = encrypt_int(42, kp.public)
    assert decrypt_int(ciphertext, kp.private) == 42
    signature = sign(b"certificate", kp.private)
    assert verify(b"certificate", signature, kp.public)
    assert not verify(b"tampered", signature, kp.public)


def test_toy_ntru_arithmetic() -> None:
    assert poly_mul([1] + [0] * 10, [2] + [0] * 10, 32)[0] == 2
    kp = keygen()
    result = authenticate(kp.public_h, kp.private_f)
    assert "accepted" in result

